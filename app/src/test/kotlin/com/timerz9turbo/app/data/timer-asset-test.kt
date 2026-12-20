package com.timerz9turbo.app.data

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the packaged native payloads.
 *
 * All three backends ship per kernel profile: the timer backend from
 * `timer-native`, the wacom backend from `wacom-native`, and the histogram
 * backend from `histogram-native`.  A stale or truncated copy silently runs
 * the previous code on a device, which is exactly the failure this test
 * prevents.
 */
class TimerAssetTest {
    private val assets = File("src/main/assets")

    private fun asset(name: String) = File(assets, name)

    /** Every mapped kernel profile ships all backends. */
    private val expected = listOf(
        "timer", "timer-6.1.57", "timer-6.1.124",
        "wacom", "wacom-6.1.57", "wacom-6.1.124",
        "histogram", "histogram-6.1.57", "histogram-6.1.124",
    )

    @Test
    fun `every mapped kernel profile ships all native backends`() {
        for (name in expected) {
            assertTrue("missing asset $name", asset(name).isFile)
        }
    }

    @Test
    fun `native payloads are static ARM64 executables`() {
        for (name in expected) {
            val file = asset(name)
            val header = file.inputStream().use { it.readNBytes(20) }
            assertEquals("$name is not ELF", 0x7f, header[0].toInt())
            assertEquals("$name is not ELF", 'E'.code, header[1].toInt())
            assertEquals("$name is not ELF", 'L'.code, header[2].toInt())
            assertEquals("$name is not ELF", 'F'.code, header[3].toInt())
            assertEquals("$name is not 64-bit", 2, header[4].toInt())
            assertEquals("$name is not little-endian", 1, header[5].toInt())
            // e_type ET_EXEC (2) for these static binaries; e_machine AArch64.
            assertEquals("$name is not an executable", 2, header[16].toInt())
            assertEquals("$name is not AArch64", 0xb7, header[18].toInt() and 0xff)
            assertEquals("$name is second AArch64 byte", 0, header[19].toInt())
        }
    }

    /**
     * A truncated copy is the failure that matters, not an arbitrary size.
     *
     * The old floor was 300 KB, which was a proxy for "the whole backend is
     * there"; the rebuilt wacom backend is a legitimate 277 KB after dropping
     * dead code, so a raw size floor now fails a perfectly good binary.  The
     * real truncation test is the ELF header plus the size of the defined
     * sections: a cut-off file cannot declare a section table that fits.
     */
    @Test
    fun `payloads are complete ELF images, not truncated copies`() {
        for (name in expected) {
            val bytes = asset(name).readBytes()
            assertTrue("$name is too small to be an ELF image", bytes.size > 0x10000)
            // e_shoff (u64 @ 0x28) + e_shnum (u16 @ 0x3c) * e_shentsize (u16 @ 0x3a)
            val shoff = java.nio.ByteBuffer.wrap(bytes, 0x28, 8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).long
            val shentsize = java.nio.ByteBuffer.wrap(bytes, 0x3a, 2)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xffff
            val shnum = java.nio.ByteBuffer.wrap(bytes, 0x3c, 2)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xffff
            val tableEnd = shoff + shentsize.toLong() * shnum
            assertTrue("$name section table runs past EOF ($tableEnd > ${bytes.size})",
                tableEnd <= bytes.size)
        }
    }

    @Test
    fun `every shipped payload is byte-distinct`() {
        val hashes = expected.map { name ->
            java.security.MessageDigest.getInstance("SHA-256")
                .digest(asset(name).readBytes())
                .joinToString("") { "%02x".format(it) }
        }
        assertEquals("profile payloads must not be copies of one binary",
            expected.size, hashes.toSet().size)
    }
}
