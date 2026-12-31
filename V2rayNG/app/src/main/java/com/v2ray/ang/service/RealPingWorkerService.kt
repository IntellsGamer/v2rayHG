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
import kotlinx.coroutines.isActive
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

internal object RealPingExecutionLimiter {
    private val customConfigMutex = Mutex()

    /**
     * Sing-box delay tests each run a whole core process, so concurrency
     * is capped well below the Xray probe concurrency. Each permit owns a
     * slot number naming that instance's separate config/log directory.
     */
    const val SING_BOX_MAX_CONCURRENT = 4
    private val singBoxSemaphore = Semaphore(SING_BOX_MAX_CONCURRENT)
    private val singBoxSlots = ConcurrentLinkedQueue((0 until SING_BOX_MAX_CONCURRENT).toList())

    suspend fun <T> run(configType: EConfigType, block: () -> T): T {
        // Custom profiles bypass speed-test trimming and start complete Xray configs.
        // Parallel teardown can abort the native probe process, so serialize their
        // JNI measurements globally across batches.
        return if (configType == EConfigType.CUSTOM) {
            customConfigMutex.withLock { block() }
        } else {
            block()
        }
    }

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
    private val onlyTcp: Boolean = false,
    private val onEvent: (RealPingEvent) -> Unit = {}
) {
    private val job = SupervisorJob()
    private val concurrency = SettingsManager.getRealPingConcurrency()
    private val dispatcher = Executors.newFixedThreadPool(if (onlyTcp) concurrency * 2 else concurrency).asCoroutineDispatcher()
    private val scope = CoroutineScope(job + dispatcher + CoroutineName("RealPingBatchWorker"))

    private val runningCount = AtomicInteger(0)
    private val totalCount = AtomicInteger(0)

    fun start() {
        val jobs = guids.map { guid ->
            totalCount.incrementAndGet()
            scope.launch {
                runningCount.incrementAndGet()
                try {
                    val result = if (onlyTcp) startTcping(guid) else startRealPing(guid)
                    if (scope.isActive) {
                        onEvent(RealPingEvent.Result(guid, result))
                    }
                } catch (_: Throwable) {
                    // ignore
                } finally {
                    val count = totalCount.decrementAndGet()
                    val left = runningCount.decrementAndGet()
                    if (scope.isActive) {
                        onEvent(RealPingEvent.Progress("$left / $count"))
                    }
                }
            }
        }

        scope.launch {
            try {
                joinAll(*jobs.toTypedArray())
                if (isActive) {
                    onEvent(RealPingEvent.Finish("0"))
                }
            } catch (_: CancellationException) {
                // If cancelled, don't send finish event to avoid confusion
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
        if (config.configType.isSingBoxType()) {
            return startSingBoxRealPing(config)
        }
        if (!config.configType.isComplexType()
            && config.configType != EConfigType.HYSTERIA2
            && config.configType != EConfigType.WIREGUARD
            && config.alpn?.startsWith("h3") != true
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
        return RealPingExecutionLimiter.run(config.configType) {
            CoreNativeManager.measureOutboundDelay(configResult.content, SettingsManager.getDelayTestUrl())
        }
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
                    LogUtil.w(AppConfig.TAG, "sing-box delay test: inbound port never opened")
                    return@runSingBox retFailure
                }
                SingBoxDelay.measureDelay(
                    socksPort = port,
                    url = SettingsManager.getDelayTestUrl(),
                    timeoutMs = timeoutMs,
                )
            } catch (e: Exception) {
                LogUtil.w(AppConfig.TAG, "sing-box delay test failed: ${e.message}")
                retFailure
            } finally {
                instance?.stop()
            }
        }
    }

    private fun startTcping(guid: String): Long {
        val retFailure = -1L

        val config = MmkvManager.decodeServerConfig(guid) ?: return retFailure
        if (config.configType.isSingBoxType()) {
            // TCP ping only where the profile address has a TCP listener;
            // serverless/DNS/endpoint/UDP types have nothing to connect to.
            if (!CoreDispatch.shouldTcpPreCheck(config.configType, config.server, config.serverPort)) {
                return retFailure
            }
            return SpeedtestManager.socketConnectTime(
                config.server.orEmpty(),
                config.serverPort.orEmpty().toInt(),
                1000,
            )
        }
        if (!config.configType.isComplexType()
            && config.configType != EConfigType.HYSTERIA2
            && config.configType != EConfigType.WIREGUARD
            && config.alpn?.split(',')?.all { it.trim().startsWith("h3") } != true
            && config.server.isNotNullEmpty()
            && config.serverPort?.toIntOrNull() != null
        ) {
            val url = config.server.orEmpty()
            val port = config.serverPort.orEmpty().toInt()
            val tcpTime = SpeedtestManager.socketConnectTime(url, port, 1000)

            return tcpTime
        }

        return retFailure
    }
}
