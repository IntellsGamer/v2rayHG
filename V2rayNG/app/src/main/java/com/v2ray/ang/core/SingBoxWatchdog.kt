package com.v2ray.ang.core

/**
 * Restart budget for one sing-box session.
 *
 * A core that exits while its session is connected is restarted at most
 * [maxRestarts] times; a further exit gives up so a core that cannot
 * stay up (rejected config, repeated crash) tears the session down
 * instead of looping. A new session gets a fresh policy, so the budget
 * never carries across user-initiated starts.
 */
class SingBoxWatchdogPolicy(private val maxRestarts: Int = 1) {

    enum class Action { RESTART, GIVE_UP }

    private var restartsUsed = 0

    /** Decision for one unexpected core exit. */
    fun onCoreDeath(): Action =
        if (restartsUsed < maxRestarts) {
            restartsUsed++
            Action.RESTART
        } else {
            Action.GIVE_UP
        }

    /** Restarts already spent in this session. */
    fun restartsUsed(): Int = restartsUsed
}
