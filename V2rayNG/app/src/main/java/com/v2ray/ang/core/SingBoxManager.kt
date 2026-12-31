package com.v2ray.ang.core

import android.content.Context
import android.os.Build
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import java.io.File
import java.io.FileOutputStream

/**
 * Owns the sing-box child process.
 *
 * The core ships as `libsingbox.so` in the APK's native library directory
 * (an executable packaged under a library name so the installer extracts it
 * with execute permission, the same trick root mode uses for hev). It runs
 * as a plain child process of the daemon; there is no JNI/libbox binding.
 *
 * All entry points block on file or process I/O and must be called off the
 * main thread. The daemon process is the only caller; a process handle held
 * by any other process proves nothing about core state.
 */
object SingBoxManager {

    private const val BINARY_NAME = "libsingbox.so"
    private const val WORK_DIR_NAME = "singbox"
    private const val CONFIG_FILE_NAME = "config.json"
    private const val LOG_FILE_NAME = "core.log"
    private const val STOP_TIMEOUT_MS = 3_000L
    private const val VERSION_TIMEOUT_MS = 5_000L
    private const val WAIT_POLL_MS = 50L

    @Volatile
    private var process: Process? = null

    private fun binaryFile(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)

    private fun workDir(context: Context): File =
        File(context.filesDir, WORK_DIR_NAME)

    /**
     * Writes [configJson] to the core work directory and starts the core
     * with it, replacing any instance this manager already started.
     * Core output is appended to `core.log` in the work directory.
     *
     * The configuration is never logged; it contains profile credentials.
     *
     * @return true when the process was started and had not already exited.
     */
    @Synchronized
    fun start(context: Context, configJson: String): Boolean {
        stopLocked()

        val binary = binaryFile(context)
        if (!binary.isFile) {
            LogUtil.e(AppConfig.TAG, "sing-box start failed: $BINARY_NAME not found in native library dir")
            return false
        }
        if (!binary.canExecute() && !binary.setExecutable(true, true)) {
            LogUtil.e(AppConfig.TAG, "sing-box start failed: $BINARY_NAME is not executable")
            return false
        }

        val dir = workDir(context)
        return try {
            if (!dir.isDirectory && !dir.mkdirs()) {
                LogUtil.e(AppConfig.TAG, "sing-box start failed: cannot create work directory")
                return false
            }
            val configFile = File(dir, CONFIG_FILE_NAME)
            configFile.writeText(configJson)

            val started = ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(dir)
                .redirectErrorStream(true)
                .apply { environment()["HOME"] = dir.absolutePath }
                .start()
            process = started
            drainOutputToLog(started, File(dir, LOG_FILE_NAME))
            if (isAlive(started)) {
                LogUtil.i(AppConfig.TAG, "sing-box core started")
                true
            } else {
                LogUtil.e(
                    AppConfig.TAG,
                    "sing-box core exited during start with code ${started.exitValue()}; see $LOG_FILE_NAME"
                )
                process = null
                false
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "sing-box start failed", e)
            process = null
            false
        }
    }

    /**
     * Copies core output to the log file on a daemon thread. Draining is
     * required even without the file: an undrained pipe fills up and blocks
     * the core. The thread ends when the process exits and closes its output.
     */
    private fun drainOutputToLog(core: Process, logFile: File) {
        Thread({
            try {
                FileOutputStream(logFile, true).use { output ->
                    core.inputStream.copyTo(output)
                }
            } catch (e: Exception) {
                LogUtil.w(AppConfig.TAG, "sing-box log drain ended", e)
            }
        }, "singbox-log").apply {
            isDaemon = true
            start()
        }
    }

    /** True while the child process started by [start] is still alive. */
    @Synchronized
    fun isRunning(): Boolean {
        val current = process ?: return false
        if (!isAlive(current)) {
            process = null
            return false
        }
        return true
    }

    /** Stops the child process, escalating to a forced kill after a grace period. */
    @Synchronized
    fun stop() {
        stopLocked()
    }

    private fun stopLocked() {
        val current = process ?: return
        process = null
        try {
            current.destroy()
            if (!waitForExit(current, STOP_TIMEOUT_MS)) {
                destroyForcibly(current)
                waitForExit(current, STOP_TIMEOUT_MS)
            }
            LogUtil.i(AppConfig.TAG, "sing-box core stopped")
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            destroyForcibly(current)
            LogUtil.w(AppConfig.TAG, "sing-box stop interrupted; core force-killed", e)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "sing-box stop failed", e)
        }
    }

    /**
     * Runs `libsingbox.so version` and returns the parsed version string
     * (for example "1.15.0"), or null when the binary is missing or its
     * output carries no version.
     */
    fun version(context: Context): String? {
        val binary = binaryFile(context)
        if (!binary.isFile) {
            return null
        }
        return try {
            val probe = ProcessBuilder(binary.absolutePath, "version")
                .redirectErrorStream(true)
                .start()
            // Version output is a few lines, well under the pipe buffer, so
            // waiting before reading cannot deadlock and keeps the timeout real.
            if (!waitForExit(probe, VERSION_TIMEOUT_MS)) {
                destroyForcibly(probe)
                return null
            }
            val output = probe.inputStream.bufferedReader().use { it.readText() }
            parseVersion(output)
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "sing-box version probe failed", e)
            null
        }
    }

    /** Extracts the version token from `sing-box version` output. */
    internal fun parseVersion(output: String): String? {
        val firstLine = output.lineSequence().firstOrNull { it.isNotBlank() } ?: return null
        return Regex("""\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?""").find(firstLine)?.value
    }

    // Process.isAlive, waitFor(timeout) and destroyForcibly need API 26;
    // minSdk is 24, so these helpers cover the older levels. Remove them
    // when minSdk reaches 26.
    private fun isAlive(target: Process): Boolean {
        return try {
            target.exitValue()
            false
        } catch (e: IllegalThreadStateException) {
            true
        }
    }

    private fun waitForExit(target: Process, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (isAlive(target)) {
            if (System.currentTimeMillis() >= deadline) {
                return false
            }
            Thread.sleep(WAIT_POLL_MS)
        }
        return true
    }

    private fun destroyForcibly(target: Process) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            target.destroyForcibly()
        } else {
            target.destroy()
        }
    }
}
