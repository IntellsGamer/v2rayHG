package com.v2ray.ang.service

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreConfigManager
import com.v2ray.ang.core.CoreDispatch
import com.v2ray.ang.core.CoreNativeManager
import com.v2ray.ang.core.SingBoxConfigManager
import com.v2ray.ang.core.SingBoxDelay
import com.v2ray.ang.core.SingBoxManager
import com.v2ray.ang.dto.RealPingEvent
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isComplexType
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SpeedtestManager
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

internal object RealPingExecutionLimiter {

    /**
     * Sing-box delay tests each run a whole core process, so concurrency
     * is capped well below the Xray probe concurrency. Each permit owns a
     * slot number naming that instance's separate config/log directory.
     */
    const val SING_BOX_MAX_CONCURRENT = 4
    private val singBoxSemaphore = Semaphore(SING_BOX_MAX_CONCURRENT)
    private val singBoxSlots = ConcurrentLinkedQueue((0 until SING_BOX_MAX_CONCURRENT).toList())

    /** Runs [block] with a sing-box worker slot, at most [SING_BOX_MAX_CONCURRENT] at once. */
    suspend fun <T> runSingBox(block: (slot: Int) -> T): T {
        return singBoxSemaphore.withPermit {
            val slot = singBoxSlots.poll() ?: 0
            try {
                block(slot)
            } finally {
                singBoxSlots.offer(slot)
            }
        }
    }
}

/**
 * Worker that runs a batch of real-ping tests independently.
 * Each batch owns its own CoroutineScope/dispatcher and can be cancelled separately.
 */
class RealPingWorkerService(
    private val context: Context,
    private val guids: List<String>,
    private val onEvent: (RealPingEvent) -> Unit = {}
) {
    private val job = SupervisorJob()
    private val concurrency = SettingsManager.getRealPingConcurrency()
    private val dispatcher = Executors.newFixedThreadPool(concurrency).asCoroutineDispatcher()
    private val scope = CoroutineScope(job + dispatcher + CoroutineName("RealPingBatchWorker"))

    private val runningCount = AtomicInteger(0)
    private val totalCount = AtomicInteger(0)

    fun start() {
        val jobs = guids.map { guid ->
            totalCount.incrementAndGet()
            scope.launch {
                runningCount.incrementAndGet()
                try {
                    val result = startRealPing(guid)
                    onEvent(RealPingEvent.Result(guid, result))
                } catch (_: Throwable) {
                    // ignore
                } finally {
                    val count = totalCount.decrementAndGet()
                    val left = runningCount.decrementAndGet()
                    onEvent(RealPingEvent.Progress("$left / $count"))
                }
            }
        }

        scope.launch {
            try {
                joinAll(*jobs.toTypedArray())
                onEvent(RealPingEvent.Finish("0"))
            } catch (_: CancellationException) {
                onEvent(RealPingEvent.Finish("-1"))
            } finally {
                close()
            }
        }
    }

    fun cancel() {
        job.cancel()
    }

    private fun close() {
        try {
            dispatcher.close()
        } catch (_: Throwable) {
            // ignore
        }
    }

    private suspend fun startRealPing(guid: String): Long {
        val retFailure = -1L

        val config = MmkvManager.decodeServerConfig(guid) ?: return retFailure
        LogUtil.i(
            AppConfig.TAG,
            "real ping dispatch: type=${config.configType} core=${CoreDispatch.coreKindFor(config.configType)}"
        )
        if (config.configType.isSingBoxType()) {
            return startSingBoxRealPing(config)
        }
        if (!config.configType.isComplexType()
            && config.configType != EConfigType.HYSTERIA2
            && config.server.isNotNullEmpty()
            && config.serverPort?.toIntOrNull() != null
        ) {
            val url = config.server.orEmpty()
            val port = config.serverPort.orEmpty().toInt()
            val tcpTime = SpeedtestManager.socketConnectTime(url, port, 1000)
            if (tcpTime <= -1L) {
                return retFailure
            }
        }

        val configResult = CoreConfigManager.getV2rayConfig4Speedtest(context, guid)
        if (!configResult.status) {
            return retFailure
        }
        return CoreNativeManager.measureOutboundDelay(configResult.content, SettingsManager.getDelayTestUrl())
    }

    /**
     * Real-delay test for a sing-box profile: an ephemeral core instance
     * on a free loopback port, then the delay URL fetched through its
     * mixed inbound. The process is always stopped, success or failure.
     */
    private suspend fun startSingBoxRealPing(config: ProfileItem): Long {
        val retFailure = -1L
        // No TCP pre-check: a 1s direct connect to the profile address
        // fails healthy profiles on slow or filtered networks and tells
        // nothing the real test through the core does not. The ephemeral
        // core test below is the measurement.
        val timeoutMs = SingBoxDelay.timeoutMillis(SettingsManager.getRealPingTimeout())
        return RealPingExecutionLimiter.runSingBox { slot ->
            var instance: SingBoxManager.SingBoxInstance? = null
            try {
                val port = Utils.findRandomFreePort()
                val configJson = SingBoxConfigManager.buildConfigForSpeedtest(
                    profile = config,
                    socksPort = port,
                    options = SingBoxConfigManager.builderOptions(context),
                    remoteDns = SettingsManager.getRemoteDnsServers().firstOrNull(),
                    domesticDns = SettingsManager.getDomesticDnsServers().firstOrNull(),
                    ipv6Enabled = MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED),
                ).toString()
                val started = SingBoxManager.startEphemeral(context, configJson, slot)
                    ?: return@runSingBox retFailure
                instance = started
                // Core startup (network joins for serverless types) shares
                // the test timeout budget with the fetch itself.
                if (!SingBoxDelay.waitForPort(port, timeoutMs) { started.isRunning() }) {
                    LogUtil.w(
                        AppConfig.TAG,
                        "sing-box delay test: inbound port never opened; core log:\n" +
                            started.logTail()
                    )
                    return@runSingBox retFailure
                }
                // Some outbounds finish an asynchronous startup probe
                // after the inbound opens and refuse dials until ready.
                // Retry within the same budget; the returned value is
                // the successful attempt's own elapsed time, so probe
                // wait does not inflate the measured delay.
                var delay = -1L
                val deadline = System.currentTimeMillis() + timeoutMs
                while (true) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0) break
                    delay = SingBoxDelay.measureDelay(
                        socksPort = port,
                        url = SettingsManager.getDelayTestUrl(),
                        timeoutMs = remaining,
                    )
                    if (delay > 0 || !started.isRunning()) break
                    if (System.currentTimeMillis() + 500L >= deadline) break
                    Thread.sleep(500L)
                }
                if (delay <= 0) {
                    LogUtil.w(
                        AppConfig.TAG,
                        "sing-box delay test failed; core log:\n" + started.logTail()
                    )
                }
                delay
            } catch (e: Exception) {
                LogUtil.w(AppConfig.TAG, "sing-box delay test failed: ${e.message}")
                retFailure
            } finally {
                instance?.stop()
            }
        }
    }
}
