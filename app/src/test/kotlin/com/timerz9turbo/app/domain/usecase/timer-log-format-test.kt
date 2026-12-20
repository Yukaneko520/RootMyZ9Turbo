package com.timerz9turbo.app.domain.usecase

import com.timerz9turbo.app.domain.model.LogTone
import org.junit.Assert.assertEquals
import org.junit.Test

class TimerLogFormatTest {
    private val format = FormatLogUseCase()

    @Test
    fun `native loaded marker and final failure have distinct tones`() {
        assertEquals(LogTone.Success, format("KSU_LOADED").tone)
        assertEquals(LogTone.Error, format("<k> result: failed (exit code=1)").tone)
        assertEquals(LogTone.Error, format("<s> error: ksud missing").tone)
    }

    @Test
    fun `ANSI sequences are stripped while retaining line separation`() {
        assertEquals("[+] writes landed\n", format("\u001b[32m[+] writes landed\u001b[0m").text)
    }

    @Test
    fun `a soft failure stays a warning even when it names a stage`() {
        // "stage ..." is also a milestone prefix, so the warning test must win.
        assertEquals(LogTone.Warning, format("[-] stage fake_cred attempt=1 failed, retrying").tone)
        assertEquals(LogTone.Warning, format("[-] plant1 burst missed; holding zombie, retryable").tone)
        assertEquals(LogTone.Warning, format("[!] no KASLR slide -- parking without reap").tone)
    }

    @Test
    fun `completed stages and a ready spray pool read as progress not errors`() {
        assertEquals(LogTone.Success, format("[+] stage fake_cred done in 120ms").tone)
        assertEquals(LogTone.Success, format("[+] spray pool=2048 sockets, 256 per thread").tone)
        assertEquals(LogTone.Success, format("[+] child heartbeat: wake received").tone)
        assertEquals(LogTone.Progress, format("[+] plant1 spray armed, releasing target").tone)
        assertEquals(LogTone.Progress, format("[+] stage fake_cred target=0x1 mode=fake attempt=1").tone)
    }

    @Test
    fun `the binary failure marker wins over a milestone phrase`() {
        // Regression: "no child heartbeat" contains the milestone phrase
        // "child heartbeat", so a milestone match first painted it green.
        assertEquals(LogTone.Error, format("[!] no child heartbeat (n=0)").tone)
        assertEquals(LogTone.Error, format("[!] child report missing (got=0/32)").tone)
        assertEquals(LogTone.Error, format("[!] fake cred page held; reboot to clean").tone)
        // A retry is a soft failure, not a hard error.
        assertEquals(LogTone.Warning, format("[-] plant1 exec succeeded (status=42); retryable").tone)
        // The success twin of the same phrase must stay green.
        assertEquals(LogTone.Success, format("[+] child heartbeat: wake received").tone)
        assertEquals(LogTone.Success, format("[+] child report uid=0 euid=0 resuid=0/0/0").tone)
    }

    @Test
    fun `the wacom clock prefix is kept in the text but not read as a tone marker`() {
        // Regression: the bracketed clock "[  330.637] " was parsed as the
        // marker, so every native line fell through to LogTone.Default and a
        // whole wacom run rendered near-white.
        val entry = format("[  330.637] [+] slide=0x1672200000")
        assertEquals("[  330.637] [+] slide=0x1672200000\n", entry.text)
        assertEquals(LogTone.Success, entry.tone)
        assertEquals(LogTone.Error, format("[  330.641] [!] uaf: reclaim NOT confirmed").tone)
        assertEquals(LogTone.Progress, format("[  330.700] [*] uaf: 3 input_dev candidate(s)").tone)
    }

    @Test
    fun `histogram info tag is progress while star keeps its warning tone`() {
        assertEquals(LogTone.Progress, format("[  314.120] [hist] prep h2w1: capture hit polls=1 topup=512").tone)
        assertEquals(LogTone.Progress, format("[  314.100] [hist] tracefs: ring not growable, staying at 7 KB").tone)
        assertEquals(LogTone.Warning, format("[  330.700] [*] safemode ON").tone)
        assertEquals(LogTone.Error, format("[  314.141] [!] ABORT: slot not reclaimed; H2 holds a dangling reference").tone)
    }

    @Test
    fun `wacom native tags are coloured instead of falling through to white`() {
        assertEquals(LogTone.Progress, format("[  331.002] [ksu] manager pkg=com.sukisu.nova").tone)
        assertEquals(LogTone.Error, format("[  331.004] [ksu] module extract FAILED in /data/local/tmp").tone)
        assertEquals(LogTone.Error, format("[  331.013] [ksu] module not loaded; skipping late-load install").tone)
        assertEquals(LogTone.Progress, format("[  331.005] [cred] attempt=0 child=11448 hits=0").tone)
        assertEquals(LogTone.Error, format("[  331.016] [child] child euid is not 0; cred patch did not land").tone)
        assertEquals(LogTone.Progress, format("[  331.007] [safemode] disabled 3 module(s)").tone)
        assertEquals(LogTone.Error, format("[  331.019] [safemode] cannot open /data/adb/modules: errno=13").tone)
        // Failures that name the condition without "fail"/"cannot".
        assertEquals(LogTone.Error, format("[  331.020] [ksu] module not loaded; skipping late-load install").tone)
        assertEquals(LogTone.Error, format("[  331.021] [child] child euid is not 0; cred patch did not land").tone)
        // A `[+]` milestone keeps its success colour even when it names a tag.
        assertEquals(LogTone.Success, format("[  331.010] [+] ksu: module extracted (700432 bytes)").tone)
        // The run banner is neutral progress, not a warning.
        assertEquals(LogTone.Progress, format("==== start Wacom 99491/ADB ====").tone)
    }
}
