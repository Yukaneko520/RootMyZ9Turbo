package com.timerz9turbo.app.domain.usecase

import com.timerz9turbo.app.domain.model.LogEntry
import com.timerz9turbo.app.domain.model.LogTone

class FormatLogUseCase {
    operator fun invoke(line: String): LogEntry {
        val text = stripAnsi(if (line.endsWith('\n')) line else "$line\n")
        /*
         * wacom-native prefixes every line with its own millisecond clock:
         * "[  330.637] [+] slide=...".  Keep it in the text (the timing is
         * useful in the log sheet) but drop it before matching, because a
         * bracketed clock is not a tone marker: without this the marker lookup
         * read "[  330.637]" and every native line fell through to Default,
         * which is why a whole wacom run rendered near-white.
         */
        val bare = text.replaceFirst(clockPrefix, "")
        val body = bare.replaceFirst(sourceTag, "")
        val marker = body.getOrNull(1).takeIf { body.startsWith('[') && body.getOrNull(2) == ']' }
        val tagged = bare
            .removePrefix("<-> ")
            .removePrefix("<b> ")
            .removePrefix("<s> ")
            .removePrefix("<k> ")
        val tone = when {
            text.startsWith("<->") -> LogTone.Error
            text.startsWith("<b>") ->
                if (tagged.contains("connected") && !tagged.contains("disconnected")) {
                    LogTone.Success
                } else {
                    LogTone.Progress
                }

            text.startsWith("<s>") -> if (looksLikeError(tagged)) LogTone.Error else LogTone.Shizuku
            text.startsWith("<k>") ->
                if (tagged.startsWith("result:")) resultTone(tagged) else LogTone.Kotlin

            tagged.startsWith("result:") -> resultTone(tagged)
            /*
             * Order matters here, and the recorded logs pinned it:
             *  1. A soft failure is a warning even when it repeats a milestone
             *     word ("stage ... failed, retrying").
             *  2. `[!]` / `[-]` are the binary's failure markers.  "no child
             *     heartbeat" contains the milestone phrase "child heartbeat",
             *     so a milestone match allowed first painted a failed run green.
             *  3. Milestones and progress only refine a non-failing line.
             */
            isTimerSoftFail(tagged) -> LogTone.Warning
            marker == '-' || marker == '!' -> LogTone.Error
            isTimerMilestone(tagged) -> LogTone.Success
            isTimerProgress(tagged) -> LogTone.Progress
            marker == '+' -> LogTone.Success
            marker == '*' -> LogTone.Warning
            /*
             * Native tags the binary prints itself.  The clock prefix is gone by
             * now, so `[ksu]` / `[cred]` / `[child]` / `[safemode]` would
             * otherwise fall through to Default (near-white) and the whole
             * wacom run would be one colour.  Tagged failures stay red.
             */
            tagged.startsWith("====") -> LogTone.Progress
            nativeTags.any(tagged::startsWith) ->
                if (looksLikeError(tagged) || isNativeSoftFail(tagged)) LogTone.Error
                else LogTone.Progress

            body.startsWith("error", ignoreCase = true) -> LogTone.Error
            body.startsWith("warning", ignoreCase = true) -> LogTone.Warning
            else -> LogTone.Default
        }
        return LogEntry(text, tone)
    }

    /*
     * Milestones are matched only on positive lines: a `[!]` marker is already
     * an error, and a soft failure is checked first, so a phrase shared by a
     * success and a failure cannot hide the failure.
     */
    private fun isTimerMilestone(line: String): Boolean = listOf(
        "OK (attempt", "de-tag done", "writes landed", "KSU_LOADED",
        "woke uid=0 euid=0", "uid=0 euid=0", "late-load rc=0", "kill disabled",
        "done in", "spray pool", "heartbeat: wake received",
        "child report uid=", "fake cred A=",
    ).any(line::contains)

    /* Soft failure: run continues, operator should notice (yellow, not red). */
    private fun isTimerSoftFail(line: String): Boolean = listOf(
        "retrying", "retryable", "burst missed", "holding zombie", "exec succeeded",
        "no KASLR slide", "no spray sockets", "cannot write /data/local/tmp/ksu_stage.sh",
    ).any(line::contains)

    private fun isTimerProgress(line: String): Boolean = listOf(
        "] stage ", "plant1 ", "recs=", "slab", "burst", "free_seen", "reaped",
        "write mode=", "fake cred ", "[ids]", "[base]", "[cred]", "[slab]",
        "endgame", "de-tag:", "pid=", "made=", "[diag]",
        // wacom-native neutral progress (printed with `[*]`)
        "symbols bound=", "finit_module", "vermagic[", "arming wacom",
        "candidate(s)", "patching uid/gid", "boot_id=", "shape=", "variant ",
        "staged variant",
    ).any(line::contains)

    private fun resultTone(text: String): LogTone =
        if (listOf("failed", "unsupported", "cancelled").any(text::contains)) LogTone.Error else LogTone.Success

    private fun looksLikeError(text: String): Boolean {
        val lower = text.lowercase()
        return lower.startsWith("error") ||
                listOf("fail", "cannot", "unable", "denied", "refus").any(lower::contains)
    }

    /*
     * wacom's `[ksu]` / `[child]` lines name a failure without using any of
     * those words: "module not loaded", "did not land", "missing".  Kept out of
     * looksLikeError so the timer's `<s>` lines keep their existing tone.
     */
    private fun isNativeSoftFail(text: String): Boolean {
        val lower = text.lowercase()
        return listOf("not loaded", "did not", "missing", "not confirmed",
            "outside .data", "no address").any(lower::contains)
    }

    private fun stripAnsi(value: String): String = value.replace(ansi, "")

    private companion object {
        val ansi = Regex("\\u001B\\[[;\\d]*m")
        val sourceTag = Regex("^\\[[a-z]+]\\s+")
        /* wacom-native prefixes every line with its own clock: "[  330.637] ".
         * The bracketed clock is not a tone marker, so it is removed before the
         * marker/native-tag checks; otherwise every native line falls through to
         * Default and the whole run renders near-white. */
        val clockPrefix = Regex("^\\[\\s*\\d+\\.\\d{3}]\\s")
        /* Tagged lines the native binaries print themselves (no <b>/<s>/<k>).
         * `[hist]` is histogram-native's neutral info tag (`[*]` stays the
         * warning tone used by timer-native). */
        val nativeTags = listOf("[ksu]", "[cred]", "[child]", "[safemode]", "[hist]")
    }
}
