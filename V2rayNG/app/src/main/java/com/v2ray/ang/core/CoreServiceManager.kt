package com.v2ray.ang.core

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.content.ContextCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.dto.OutboundTrafficStat
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.extension.isComplexType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.extension.toastError
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SpeedtestManager
import com.v2ray.ang.root.RootManager
import com.v2ray.ang.service.CoreProxyOnlyService
import com.v2ray.ang.service.CoreRootService
import com.v2ray.ang.service.CoreVpnService
import com.v2ray.ang.service.DialerNativeService
import com.v2ray.ang.service.DialerWebviewService
import com.v2ray.ang.service.IDialerService
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.MessageUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.ProcessFinder
import java.lang.ref.SoftReference
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

object CoreServiceManager {

    private val coreController: CoreController = CoreNativeManager.newCoreController(CoreCallback())
    private val mMsgReceive = ReceiveMessageHandler()

    /** Whether [mMsgReceive] is currently registered on the service. */
    @Volatile
    private var receiverRegistered = false
    private var currentConfig: ProfileItem? = null
    private var processFinder: XrayProcessFinder? = null
    private var browserDialer: IDialerService? = null

    /**
     * Core serving the current session, null when stopped. The daemon
     * process is the authority: for sing-box this tracks the child process
     * owned by [SingBoxManager] in this process.
     */
    @Volatile
    private var runningKind: CoreKind? = null

    /** Last cumulative clash-API totals, for per-interval speed deltas. */
    @Volatile
    private var lastSingBoxTotals: SingBoxClashStats.Totals? = null

    /**
     * Session counter for the sing-box watchdog. Each sing-box launch and
     * each stop advances it, so a watchdog from an earlier session can
     * tell it no longer owns the core and exit without acting.
     */
    private val singBoxSession = AtomicInteger(0)

    /** How often the watchdog checks that the sing-box process lives. */
    private const val WATCHDOG_POLL_MS = 2_000L

    var serviceControl: SoftReference<ServiceControl>? = null
        set(value) {
            field = value
            val service = value?.get()?.getService()
            CoreNativeManager.initCoreEnv(service)
            if (service != null && processFinder == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                processFinder = XrayProcessFinder(service)
                coreController.registerProcessFinder(processFinder)
            }
        }

    /**
     * Starts the V2Ray service from a toggle action.
     * @param context The context from which the service is started.
     * @return True if the service was started successfully, false otherwise.
     */
    fun startVServiceFromToggle(context: Context): Boolean {
        if (MmkvManager.getSelectServer().isNullOrEmpty()) {
            context.toast(R.string.app_tile_first_use)
            return false
        }
        try {
            startContextService(context)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: ${e.message}", e)
            context.toast(e.message ?: e.javaClass.simpleName)
            return false
        }
        return true
    }

    /**
     * Starts the V2Ray service.
     * @param context The context from which the service is started.
     * @param guid The GUID of the server configuration to use (optional).
     */
    fun startVService(context: Context, guid: String? = null) {
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: startVService from ${context::class.java.simpleName}")

        if (guid != null) {
            MmkvManager.setSelectServer(guid)
        }

        try {
            startContextService(context)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: ${e.message}", e)
            context.toast(e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Stops the V2Ray service.
     * @param context The context from which the service is stopped.
     */
    fun stopVService(context: Context) {
        //context.toast(R.string.toast_services_stop)
        MessageUtil.sendMsg2Service(context, AppConfig.MSG_STATE_STOP, "")
    }

    /**
     * Checks if the V2Ray service is running.
     * @return True if the service is running, false otherwise.
     */
    fun isRunning() = coreController.isRunning || SingBoxManager.isRunning()

    /** True while the sing-box child process serves the current session. */
    fun isSingBoxRunning() = runningKind == CoreKind.SING_BOX && SingBoxManager.isRunning()

    /**
     * Gets the name of the currently running server.
     * @return The name of the running server.
     */
    fun getRunningServerName() = currentConfig?.remarks.orEmpty()

    /**
     * Starts the context service for V2Ray.
     * Chooses between VPN service or Proxy-only service based on user settings.
     * @param context The context from which the service is started.
     * @throws IllegalStateException if the core is already running, no server is selected,
     *   server config cannot be decoded, or server configuration is invalid.
     * @throws Exception if the foreground service fails to start.
     */
    @Throws(Exception::class)
    private fun startContextService(context: Context) {
        if (isRunning()) {
            LogUtil.w(AppConfig.TAG, "StartCore-Manager: Core already running")
            return
        }

        val guid = MmkvManager.getSelectServer()
            ?: run {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: No server selected")
                error(context.getString(R.string.app_tile_first_use))
            }

        val config = MmkvManager.decodeServerConfig(guid)
            ?: run {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to decode server config")
                error(context.getString(R.string.toast_config_file_invalid))
            }

        // Sing-box types validate in their config builder; several are
        // serverless and have no server address to check here.
        if (!config.configType.isComplexType()
            && !config.configType.isSingBoxType()
            && !Utils.isValidUrl(config.server)
            && !Utils.isPureIpAddress(config.server.orEmpty())
        ) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Invalid server configuration")
            error(context.getString(R.string.toast_config_file_invalid))
        }

        // refresh socks port when enabled dynamic socks port
        SettingsManager.refreshRuntimeSocksPort()

//        val result = V2rayConfigUtil.getV2rayConfig(context, guid)
//        if (!result.status) error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })

        if (config.insecure == true) {
            context.toastError(R.string.toast_allow_insecure_deprecated)
            context.toastError(R.string.toast_allow_insecure_deprecated)
        }

        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_PROXY_SHARING)) {
            context.toast(R.string.toast_warning_pref_proxysharing_short)
        } else {
            context.toast(R.string.toast_services_start)
        }

        val isRootMode = SettingsManager.isRootMode()
        if (isRootMode && !RootManager.isRootAvailable()) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: root mode requires root but none available")
            error(context.getString(R.string.toast_root_required))
        }

        val intent = if (isRootMode) {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting Root service")
            Intent(context.applicationContext, CoreRootService::class.java)
        } else if (SettingsManager.isVpnMode()) {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting VPN service")
            Intent(context.applicationContext, CoreVpnService::class.java)
        } else {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting Proxy service")
            Intent(context.applicationContext, CoreProxyOnlyService::class.java)
        }

        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (e: SecurityException) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Missing permission to start foreground service", e)
            throw IllegalStateException(e.message ?: e.javaClass.simpleName, e)
        } catch (e: RuntimeException) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                e.javaClass.name == "android.app.ForegroundServiceStartNotAllowedException"
            ) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Foreground service start not allowed", e)
                throw IllegalStateException(e.message ?: e.javaClass.simpleName, e)
            }
            throw e
        }
    }

    /**
     * Refer to the official documentation for [registerReceiver](https://developer.android.com/reference/androidx/core/content/ContextCompat#registerReceiver(android.content.Context,android.content.BroadcastReceiver,android.content.IntentFilter,int):
     * `registerReceiver(Context, BroadcastReceiver, IntentFilter, int)`.
     * Starts the V2Ray core service.
     */
    fun startCoreLoop(vpnInterface: ParcelFileDescriptor?): Boolean {
        if (isRunning()) {
            LogUtil.w(AppConfig.TAG, "StartCore-Manager: Core already running")
            return false
        }

        val service = getService()
        if (service == null) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Service is null")
            return false
        }

        try {
            doStartCoreLoop(service, vpnInterface)
            return true
        } catch (e: Exception) {
            val message = e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: $message", e)
            // Release whatever this attempt acquired; the owning service
            // stops itself on the false return.
            singBoxSession.incrementAndGet()
            SingBoxManager.stopAsync()
            runningKind = null
            lastSingBoxTotals = null
            unregisterReceiverIfRegistered(service)
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
            NotificationManager.cancelNotification()
            return false
        }
    }

    @Throws(Exception::class)
    private fun doStartCoreLoop(service: Service, vpnInterface: ParcelFileDescriptor?) {
        val guid = MmkvManager.getSelectServer() ?: error("No server selected")
        val config = MmkvManager.decodeServerConfig(guid) ?: error("Failed to decode server config")

        LogUtil.i(
            AppConfig.TAG,
            "StartCore-Manager: Starting core loop for ${config.remarks} " +
                "type=${config.configType} core=${CoreDispatch.coreKindFor(config.configType)} " +
                "socksPort=${SettingsManager.getSocksPort()} hev=${SettingsManager.isUsingHevTun()}"
        )

        val mFilter = IntentFilter(AppConfig.BROADCAST_ACTION_SERVICE)
        mFilter.addAction(Intent.ACTION_SCREEN_ON)
        mFilter.addAction(Intent.ACTION_SCREEN_OFF)
        mFilter.addAction(Intent.ACTION_USER_PRESENT)
        ContextCompat.registerReceiver(service, mMsgReceive, mFilter, Utils.receiverFlags())
        receiverRegistered = true

        if (CoreDispatch.coreKindFor(config.configType) == CoreKind.SING_BOX) {
            launchSingBoxCore(service, config)
            return
        }
        // A profile switch must never leave the other core holding the port.
        singBoxSession.incrementAndGet()
        SingBoxManager.stop()

        val result = CoreConfigManager.getV2rayConfig(service, guid)
        LogUtil.d(AppConfig.TAG, result.content)
        if (!result.status) {
            error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })
        }

        currentConfig = config
        var tunFd = vpnInterface?.fd ?: 0
        val dialerAddr = if (currentConfig?.browserDialerMode.isNullOrEmpty()) {
            ""
        } else {
            "127.0.0.1:${Utils.findRandomFreePort()}"
        }
        if (SettingsManager.isUsingHevTun()) {
            tunFd = 0
        }

        NotificationManager.showNotification(currentConfig)
        CoreNativeManager.reconcileBrowserDialer(dialerAddr)
        coreController.startLoop(result.content, tunFd)

        if (!coreController.isRunning) {
            error("Core failed to start")
        }

        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }
        if (config.browserDialerMode == "OkHttp") {
            browserDialer = DialerNativeService()
            browserDialer!!.start(service, dialerAddr)
        } else if (config.browserDialerMode == "WebView") {
            browserDialer = DialerWebviewService()
            browserDialer!!.start(service, dialerAddr)
        }

        runningKind = CoreKind.XRAY
        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
        NotificationManager.startSpeedNotification()
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core started successfully")
    }

    /**
     * Starts the sing-box child process for [config]. The generated config
     * exposes the same mixed SOCKS/HTTP inbound on the configured SOCKS
     * port as the Xray path, so every run mode works unchanged: VPN mode
     * feeds it through hev tun2socks (forced for sing-box profiles, the
     * core has no TUN inbound here), proxy-only mode uses the inbound
     * alone, and root mode's hev instance forwards to the same port.
     * The generated configuration is never logged; it holds credentials.
     */
    @Throws(Exception::class)
    private fun launchSingBoxCore(service: Service, config: ProfileItem) {
        val configJson = SingBoxConfigManager.buildConfig(service, config).toString()

        currentConfig = config
        lastSingBoxTotals = null
        NotificationManager.showNotification(currentConfig)
        val socksPort = SettingsManager.getSocksPort()
        startSingBoxProcess(service, configJson, socksPort)?.let { error(it) }
        runningKind = CoreKind.SING_BOX

        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }
        CoreNativeManager.reconcileBrowserDialer("")

        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
        NotificationManager.startSpeedNotification()
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: sing-box core started successfully")

        startSingBoxWatchdog(service, configJson, socksPort)
    }

    /**
     * Starts the sing-box process and waits for its mixed inbound to
     * accept connections. Returns an error message with the core log
     * tail on failure, or null once the inbound is open.
     */
    private fun startSingBoxProcess(service: Service, configJson: String, socksPort: Int): String? {
        if (!SingBoxManager.start(service, configJson) || !SingBoxManager.isRunning()) {
            return "sing-box core failed to start:\n" + SingBoxManager.logTail(service)
        }
        // Process-alive is not started: a config the core rejects exits
        // after the spawn check, leaving VPN up with no inbound. Wait for
        // the mixed inbound to accept, like the delay test does.
        if (!SingBoxDelay.waitForPort(socksPort, 10_000L) { SingBoxManager.isRunning() }) {
            val tail = SingBoxManager.logTail(service)
            SingBoxManager.stop()
            return "sing-box inbound port $socksPort never opened:\n$tail"
        }
        return null
    }

    /**
     * Watches the sing-box process for the rest of the session. The core
     * is a child process with no exit callback into the app, so without
     * this a core that dies mid-session leaves the UI connected and the
     * proxy port refusing forever. One unexpected exit restarts the core
     * with the same config; a second one tears the session down and
     * surfaces the core log instead of silent refusal.
     */
    private fun startSingBoxWatchdog(service: Service, configJson: String, socksPort: Int) {
        val session = singBoxSession.incrementAndGet()
        val policy = SingBoxWatchdogPolicy()
        CoroutineScope(Dispatchers.IO).launch {
            while (singBoxSession.get() == session && runningKind == CoreKind.SING_BOX) {
                delay(WATCHDOG_POLL_MS)
                if (singBoxSession.get() != session || runningKind != CoreKind.SING_BOX) {
                    break
                }
                if (SingBoxManager.isRunning()) {
                    continue
                }
                val tail = SingBoxManager.logTail(service)
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: sing-box core exited mid-session:\n$tail")
                when (policy.onCoreDeath()) {
                    SingBoxWatchdogPolicy.Action.RESTART -> {
                        LogUtil.i(AppConfig.TAG, "StartCore-Manager: restarting sing-box core")
                        val restartError = startSingBoxProcess(service, configJson, socksPort)
                        if (restartError == null) {
                            lastSingBoxTotals = null
                            LogUtil.i(AppConfig.TAG, "StartCore-Manager: sing-box core restarted")
                            continue
                        }
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: sing-box restart failed: $restartError")
                        giveUpSingBoxSession(service, session, restartError)
                    }

                    SingBoxWatchdogPolicy.Action.GIVE_UP -> {
                        giveUpSingBoxSession(
                            service, session,
                            "sing-box core exited mid-session:\n$tail"
                        )
                    }
                }
                break
            }
        }
    }

    /**
     * Ends a sing-box session whose core cannot stay up: stops the
     * owning service (VPN, proxy-only, or root) so routing never points
     * at a dead inbound, then reports the failure with the core log.
     * The failure message goes out after teardown so it is not
     * overwritten by the stop-success broadcast.
     */
    private fun giveUpSingBoxSession(service: Service, session: Int, message: String) {
        if (singBoxSession.get() != session || runningKind != CoreKind.SING_BOX) {
            return
        }
        // Claim the session end before teardown so no other watchdog
        // pass or stop path races this one.
        singBoxSession.incrementAndGet()
        serviceControl?.get()?.stopService()
        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
        NotificationManager.cancelNotification()
    }

    /**
     * Stops the V2Ray core service.
     * Unregisters broadcast receivers, stops notifications, and shuts down plugins.
     * @return True if the core was stopped successfully, false otherwise.
     */
    fun stopCoreLoop(): Boolean {
        val service = getService() ?: return false

        // Invalidate the watchdog before stopping the core so it does
        // not read the intentional stop as a mid-session death.
        singBoxSession.incrementAndGet()
        // Async but generation-safe: the captured sing-box instance is the
        // only one stopped, and a following start waits for its port.
        SingBoxManager.stopAsync()
        runningKind = null
        lastSingBoxTotals = null
        currentConfig = null

        if (coreController.isRunning) {
            CoroutineScope(Dispatchers.IO).launch {
                try {
                    coreController.stopLoop()
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop V2Ray loop", e)
                }
            }
        }

        // Close existing browser dialer
        CoreNativeManager.reconcileBrowserDialer("")
        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }

        MessageUtil.sendMsg2UI(service, AppConfig.MSG_STATE_STOP_SUCCESS, "")
        NotificationManager.cancelNotification()

        unregisterReceiverIfRegistered(service)

        return true
    }

    /**
     * Unregisters [mMsgReceive] only when a start attempt registered it.
     * The stop path also runs after a failed start (which already
     * unregistered) and when nothing ever started; unregistering again
     * throws "Receiver not registered".
     */
    private fun unregisterReceiverIfRegistered(service: Service) {
        if (!receiverRegistered) return
        receiverRegistered = false
        try {
            service.unregisterReceiver(mMsgReceive)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to unregister receiver", e)
        }
    }

    /**
     * Queries and resets all outbound traffic counters in one core call.
     * Go side format: tag,direction,value;tag,direction,value;
     */
    fun queryAllOutboundTrafficStats(): List<OutboundTrafficStat> {
        if (isSingBoxRunning()) {
            return querySingBoxTrafficStats()
        }
        // The stats manager is gone once the core stops, querying it then
        // reaches into freed state.
        if (!coreController.isRunning) return emptyList()

        val payload = coreController.queryAllOutboundTrafficStats()

        val result = ArrayList<OutboundTrafficStat>()

        payload.split(';').forEach { entry ->
            if (entry.isBlank()) return@forEach

            val parts = entry.split(',', limit = 3)
            if (parts.size != 3) return@forEach

            val value = parts[2].toLongOrNull() ?: return@forEach

            result.add(
                OutboundTrafficStat(
                    tag = parts[0],
                    direction = parts[1],
                    value = value,
                )
            )
        }
//        LogUtil.d(AppConfig.TAG, "Queried outbound traffic stats: $result")
        return result
    }

    /**
     * Per-interval sing-box traffic in the same shape the Xray query
     * returns, derived from cumulative clash-API totals. The clash API
     * does not split proxy/direct, so everything is reported under the
     * proxy tag. Any fetch or parse failure yields zeros, never a crash.
     * Blocking network I/O; the speed notification loop calls this on IO.
     */
    private fun querySingBoxTrafficStats(): List<OutboundTrafficStat> {
        val totals = SingBoxClashStats.fetchTotals()
            ?: return listOf(
                OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.UPLINK, 0L),
                OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.DOWNLINK, 0L),
            )
        val delta = SingBoxClashStats.delta(totals, lastSingBoxTotals)
        lastSingBoxTotals = totals
        return listOf(
            OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.UPLINK, delta.uploadTotal),
            OutboundTrafficStat(AppConfig.TAG_PROXY, AppConfig.DOWNLINK, delta.downloadTotal),
        )
    }

    /**
     * Measures the connection delay for the current V2Ray configuration.
     * Tests with primary URL first, then falls back to alternative URL if needed.
     * Also fetches remote IP information if the delay test was successful.
     */
    private fun measureV2rayDelay() {
        if (!isRunning()) {
            return
        }

        CoroutineScope(Dispatchers.IO).launch {
            val service = getService() ?: return@launch
            var time = -1L
            var errorStr = ""

            try {
                time = measureCurrentDelay(SettingsManager.getDelayTestUrl())
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                errorStr = e.message?.substringAfter("\":") ?: "empty message"
            }
            if (time == -1L) {
                try {
                    time = measureCurrentDelay(SettingsManager.getDelayTestUrl(true))
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                    errorStr = e.message?.substringAfter("\":") ?: "empty message"
                }
            }

            val result = if (time >= 0) {
                service.getString(R.string.connection_test_available, time)
            } else {
                service.getString(R.string.connection_test_error, errorStr)
            }
            MessageUtil.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_SUCCESS, result)

            // Only fetch IP info if the delay test was successful
            if (time >= 0) {
                SpeedtestManager.getRemoteIPInfo()?.let { ip ->
                    MessageUtil.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_SUCCESS, "$result\n$ip")
                }
            }
        }
    }

    /**
     * Delay of the running core against [url]: Xray measures internally,
     * sing-box is measured by fetching through its running mixed inbound.
     * Blocking; called on the connection-test scope.
     */
    private fun measureCurrentDelay(url: String): Long {
        return if (isSingBoxRunning()) {
            SingBoxDelay.measureDelay(
                socksPort = SettingsManager.getSocksPort(),
                url = url,
                timeoutMs = SingBoxDelay.timeoutMillis(SettingsManager.getRealPingTimeout()),
                username = SettingsManager.getSocksUsername(),
                password = SettingsManager.getSocksPassword(),
            )
        } else {
            coreController.measureDelay(url)
        }
    }

    /**
     * Gets the current service instance.
     * @return The current service instance, or null if not available.
     */
    private fun getService(): Service? {
        return serviceControl?.get()?.getService()
    }

    /**
     * Core callback handler implementation for handling V2Ray core events.
     * Handles startup, shutdown, socket protection, and status emission.
     */
    private class CoreCallback : CoreCallbackHandler {
        /**
         * Called when V2Ray core starts up.
         * @return 0 for success, any other value for failure.
         */
        override fun startup(): Long {
            return 0
        }

        /**
         * Called when V2Ray core shuts down.
         * @return 0 for success, any other value for failure.
         */
        override fun shutdown(): Long {
            val serviceControl = serviceControl?.get() ?: return -1
            return try {
                serviceControl.stopService()
                0
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop service", e)
                -1
            }
        }

        /**
         * Called when V2Ray core emits status information.
         * @param l Status code.
         * @param s Status message.
         * @return Always returns 0.
         */
        override fun onEmitStatus(l: Long, s: String?): Long {
            return 0
        }
    }

    /**
     * Process finder implementation for Xray core.
     * Uses ConnectivityManager to find the owning UID of a connection based on network parameters.
     */
    private class XrayProcessFinder(context: Context) : ProcessFinder {
        private val cm: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)

        override fun findProcessByConnection(network: String, srcIP: String, srcPort: Long, destIP: String, destPort: Long): Long {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1L
            if (cm == null) return -1L
            val proto = when (network) {
                "tcp" -> OsConstants.IPPROTO_TCP
                "udp" -> OsConstants.IPPROTO_UDP
                else -> return -1L
            }

            if (destIP.isBlank() || destPort == 0L) {
                LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to :$destPort, (no dest)")
                return -1L
            }

            return try {
                val uid = cm.getConnectionOwnerUid(
                    proto,
                    InetSocketAddress(srcIP, srcPort.toInt()),
                    InetSocketAddress(destIP, destPort.toInt())
                ).toLong()
                LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to $destIP:$destPort, uid=$uid")
                //LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to $destIP:$destPort, uid=$uid,${PackageUidResolver.uidToPackageName(uid.toString())}")

                uid
            } catch (_: Exception) {
                -1L
            }
        }
    }

    /**
     * Broadcast receiver for handling messages sent to the service.
     * Handles registration, service control, and screen events.
     */
    private class ReceiveMessageHandler : BroadcastReceiver() {
        /**
         * Handles received broadcast messages.
         * Processes service control messages and screen state changes.
         * @param ctx The context in which the receiver is running.
         * @param intent The intent being received.
         */
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val serviceControl = serviceControl?.get() ?: return
            when (intent?.getIntExtra("key", 0)) {
                AppConfig.MSG_REGISTER_CLIENT -> {
                    if (isRunning()) {
                        MessageUtil.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_RUNNING, "")
                    } else {
                        MessageUtil.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_NOT_RUNNING, "")
                    }
                }

                AppConfig.MSG_UNREGISTER_CLIENT -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_START -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_STOP -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Stop service")
                    serviceControl.stopService()
                }

                AppConfig.MSG_STATE_RESTART -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Restart service")
                    serviceControl.stopService()
                    Thread.sleep(500L)
                    startVService(serviceControl.getService())
                }

                AppConfig.MSG_MEASURE_DELAY -> {
                    measureV2rayDelay()
                }
            }

            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen off")
                    NotificationManager.stopSpeedNotification()
                }

                Intent.ACTION_SCREEN_ON -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen on")
                    NotificationManager.startSpeedNotification()
                }
            }
        }
    }
}