package ltechnologies.onionphone.onionvpn.core.tor.control

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Control audit #7: 32-byte cookie enforcement + brief short-read await. */
class TorControlClientCookieTest {

    private fun tempCookie(bytes: ByteArray): File {
        val file = Files.createTempFile("cookie", ".bin").toFile()
        file.writeBytes(bytes)
        file.deleteOnExit()
        return file
    }

    private fun seqBytes(n: Int): ByteArray = ByteArray(n) { it.toByte() }

    @Test
    fun cookieBytesToHex_exact32Uppercase() {
        val hex = TorControlClient.cookieBytesToHex(seqBytes(32))
        assertEquals(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            hex,
        )
        assertEquals(64, hex.length)
    }

    @Test
    fun cookieBytesToHex_rejectsNon32() {
        assertThrows(Exception::class.java) { TorControlClient.cookieBytesToHex(seqBytes(31)) }
        assertThrows(Exception::class.java) { TorControlClient.cookieBytesToHex(seqBytes(33)) }
        assertThrows(Exception::class.java) { TorControlClient.cookieBytesToHex(ByteArray(0)) }
    }

    @Test
    fun readCookieHex_acceptsFullFileImmediately() {
        val file = tempCookie(seqBytes(32))
        var sleeps = 0
        val hex = TorControlClient.readCookieHex(file, awaitMs = 0L, sleeper = { sleeps++ })
        assertEquals(64, hex.length)
        assertEquals(0, sleeps)
    }

    @Test
    fun readCookieHex_awaitsShortReadCompletion() {
        val file = tempCookie(seqBytes(10))
        var sleeps = 0
        val hex = TorControlClient.readCookieHex(
            file,
            awaitMs = 5_000L,
            pollMs = 1L,
            sleeper = {
                sleeps++
                if (sleeps == 2) {
                    // Simulate Tor finishing its cookie write.
                    file.writeBytes(seqBytes(32))
                }
            },
        )
        assertEquals(64, hex.length)
        assertTrue(sleeps >= 2)
    }

    @Test
    fun readCookieHex_rejectsShortMissingAndOversized() {
        val noSleep: (Long) -> Unit = { throw AssertionError("must not sleep past deadline") }

        val short = tempCookie(seqBytes(31))
        val shortErr = assertThrows(Exception::class.java) {
            TorControlClient.readCookieHex(short, awaitMs = 0L, sleeper = noSleep)
        }
        assertTrue(shortErr.message.orEmpty().contains("31"))

        val missing = File(Files.createTempDirectory("cookie-missing").toFile(), "absent-cookie")
        val missingErr = assertThrows(Exception::class.java) {
            TorControlClient.readCookieHex(missing, awaitMs = 0L, sleeper = noSleep)
        }
        assertTrue(missingErr.message.orEmpty().contains("missing"))

        val oversized = tempCookie(seqBytes(64))
        val bigErr = assertThrows(Exception::class.java) {
            TorControlClient.readCookieHex(oversized, awaitMs = 5_000L, sleeper = noSleep)
        }
        assertTrue(bigErr.message.orEmpty().contains("64"))
        assertFalse(bigErr.message.orEmpty().contains("000102"))
    }
}
