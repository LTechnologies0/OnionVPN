package ltechnologies.onionphone.onionvpn.core.tor.config

import java.io.File
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class TorBridgeConfigTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun detectsTransports() {
        assertEquals("obfs4", TorBridgeConfig.transportOf("obfs4 192.0.2.1:443 FPR cert=x iat-mode=0"))
        assertEquals("snowflake", TorBridgeConfig.transportOf("Bridge snowflake 192.0.2.3:80 FPR"))
        assertEquals("webtunnel", TorBridgeConfig.transportOf("webtunnel 192.0.2.1:443 FPR url=https://x.example"))
        assertEquals("conjure", TorBridgeConfig.transportOf("conjure 192.0.2.1:443 FPR"))
        assertEquals("meek_lite", TorBridgeConfig.transportOf("meek_lite 192.0.2.20:80 url=https://x front=y"))
        assertEquals(null, TorBridgeConfig.transportOf("192.0.2.1:443 AABBCC"))
    }

    @Test
    fun lyrebirdEmitsFullTorBrowserCtp() {
        val libDir = tmp.newFolder("lib")
        File(libDir, TorBridgeConfig.LIB_LYREBIRD).writeText("fake")
        File(libDir, TorBridgeConfig.LIB_CONJURE).writeText("fake")
        val fragment = TorBridgeConfig.torrcFragment(
            bridgeText = "obfs4 192.95.36.142:443 CDF2 cert=qUV iat-mode=1",
            nativeLibraryDir = libDir,
        )
        assertTrue(fragment.contains("UseBridges 1"))
        assertTrue(fragment.contains("ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec "))
        assertTrue(fragment.contains("ClientTransportPlugin snowflake exec "))
        assertTrue(fragment.contains("ClientTransportPlugin conjure exec "))
        assertTrue(fragment.contains(TorBridgeConfig.CONJURE_REGISTER_URL))
        assertTrue(fragment.contains(TorBridgeConfig.LIB_LYREBIRD))
        assertTrue(fragment.contains("Bridge obfs4 192.95.36.142:443"))
    }

    @Test
    fun legacyFallbackWithoutLyrebird() {
        val libDir = tmp.newFolder("lib")
        File(libDir, TorBridgeConfig.LIB_OBFS4PROXY).writeText("fake")
        val lines = TorBridgeConfig.clientTransportPluginLines(
            bridgeText = "meek_lite 192.0.2.20:80 url=https://example front=x",
            nativeLibraryDir = libDir,
        )
        assertEquals(1, lines.size)
        assertTrue(lines[0].startsWith("ClientTransportPlugin meek_lite exec "))
        assertTrue(lines[0].contains(TorBridgeConfig.LIB_OBFS4PROXY))
    }

    @Test
    fun snowflakeViaLyrebird() {
        val libDir = tmp.newFolder("lib")
        File(libDir, TorBridgeConfig.LIB_LYREBIRD).writeText("fake")
        val lines = TorBridgeConfig.clientTransportPluginLines(
            bridgeText = "snowflake 192.0.2.3:80 FPR fingerprint=FPR",
            nativeLibraryDir = libDir,
        )
        assertTrue(lines.any { it.contains("snowflake exec ") && it.contains(TorBridgeConfig.LIB_LYREBIRD) })
    }

    @Test
    fun webtunnelRequiresLyrebirdOrObfs4proxy() {
        val libDir = tmp.newFolder("lib")
        File(libDir, TorBridgeConfig.LIB_LYREBIRD).writeText("fake")
        val fragment = TorBridgeConfig.torrcFragment(
            bridgeText = "webtunnel [2001:db8::1]:443 FPR url=https://wt.example/ path=/tor",
            nativeLibraryDir = libDir,
        )
        assertTrue(fragment.contains("Bridge webtunnel "))
        assertTrue(fragment.contains("utls=none"))
        assertTrue(fragment.contains("webtunnel exec ") || fragment.contains("scramblesuit,webtunnel"))
    }

    @Test
    fun webtunnelInjectsUtlsNoneWhenMissing() {
        val line = "webtunnel [2001:db8::1]:443 AABBCCDDEEFF00112233445566778899AABBCCDD url=https://deardrloveagain.com/x ver=0.0.4"
        val out = TorBridgeConfig.normalizeBridgeLine(line)
        assertTrue(out.contains("utls=none"))
        assertTrue(out.contains("url=https://deardrloveagain.com/x"))
        assertTrue(out.contains("addr=deardrloveagain.com:443"))
        assertTrue(out.matches(Regex("""webtunnel 192\.0\.2\.\d+:443 .*""")))
        assertFalse(out.contains("2001:db8"))
    }

    @Test
    fun webtunnelReplacesBrokenRandomizedUtls() {
        val line =
            "webtunnel 192.0.2.1:443 AABBCCDDEEFF00112233445566778899AABBCCDD url=https://x.example/p utls=hellorandomizednoalpn"
        val out = TorBridgeConfig.normalizeBridgeLine(line)
        assertTrue(out.contains("utls=none"))
        assertFalse(out.contains("hellorandomizednoalpn"))
        assertTrue(out.contains("addr=x.example:443"))
    }

    @Test
    fun webtunnelKeepsExplicitChromeUtls() {
        val line =
            "webtunnel 192.0.2.1:443 AABBCCDDEEFF00112233445566778899AABBCCDD url=https://x.example/p utls=hellochrome_auto"
        val out = TorBridgeConfig.normalizeBridgeLine(line)
        assertTrue(out.contains("utls=hellochrome_auto"))
        assertTrue(out.contains("addr=x.example:443"))
    }

    /** Torrc audit #3: structural validation of normalized bridge lines. */
    @Test
    fun validateBridgeLine_acceptsRealForms() {
        val ok = listOf(
            // Shipped preset shapes (pt_bridges.json).
            "obfs4 192.95.36.142:443 CDF2E852BF539B82BD10E27E9115A31734E378C2 cert=qUVQ0srL1JI/vO6V6m/24anYXiJD3QP2HgzUKQtQ7GRqqUvs7P+tG43RtAqdhLOALP7DJQ iat-mode=1",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478 utls-imitate=hellorandomizedalpn",
            "webtunnel [2001:db8::1]:443 AABBCCDDEEFF00112233445566778899AABBCCDD url=https://x.example/p utls=none addr=x.example:443",
            "meek_lite 192.0.2.20:80 url=https://example front=x",
            "conjure 192.0.2.1:443",
            "192.0.2.1:443 AABBCCDD00112233445566778899AABBCCDDEEFF00",
            "Bridge obfs4 bridges.example.org:8443 FPR cert=x",
            "BRIDGE obfs4 192.0.2.1:443 FPR cert=x",
            "obfs4 example.com:443 FPR cert=x",
        )
        for (line in ok) {
            TorBridgeConfig.validateBridgeLine(line)
        }
        // Case-insensitive BRIDGE prefix detection (audit #3).
        assertEquals("obfs4", TorBridgeConfig.transportOf("BRIDGE obfs4 192.0.2.1:443 FPR"))
    }

    /** Torrc audit #3: malformed lines and torrc hazards are rejected. */
    @Test
    fun validateBridgeLine_rejectsMalformedAndHazards() {
        val bs = 92.toChar()
        val bad = listOf(
            "obfs4", // transport only, no address
            "obfs4 192.0.2.1 FPR cert=x", // no port
            "obfs4 192.0.2.1:99999 FPR cert=x", // port out of range
            "obfs4 192.0.2.1:0 FPR cert=x", // port zero
            "obfs4 999.1.1.1:443 FPR cert=x", // bad IPv4 (also bad hostname label)
            "obfs4 [2001:db8:::1]:443 FPR cert=x", // bad IPv6
            "obfs4 2001:db8::1:443 FPR cert=x", // unbracketed IPv6 addr
            "unknownpt 192.0.2.1:443 FPR", // unsupported transport
            "obfs4 192.0.2.1:443 FPR cert=x # comment",
            "obfs4 192.0.2.1:443 FPR cert=\"x\"",
            "obfs4 192.0.2.1:443 FPR cert=x$bs", // trailing backslash continuation
            "obfs4 192.0.2.1:443 FPR =x", // malformed kv (empty key)
            "obfs4 192.0.2.1:443 FPR cert=", // empty kv value
        )
        for (line in bad) {
            assertThrows("should reject: $line", Exception::class.java) {
                TorBridgeConfig.validateBridgeLine(line)
            }
        }
        // Through parseLines (the torrc sink path).
        assertThrows(Exception::class.java) {
            TorBridgeConfig.parseLines("obfs4 192.0.2.1:443 FPR cert=x # injected")
        }
        assertThrows(Exception::class.java) {
            TorBridgeConfig.parseLines("obfs4")
        }
    }

    /** Torrc audit #3: CTP-only text is not "configured"; no UseBridges. */
    @Test
    fun ctpOnlyText_notConfigured_noFragment() {
        val text = "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy"
        assertFalse(TorBridgeConfig.isConfigured(text))
        assertEquals("", TorBridgeConfig.torrcFragment(text, null))
        assertTrue(TorBridgeConfig.isConfigured("obfs4 192.0.2.1:443 FPR cert=x"))
    }

    @Test
    fun torConfigWriterIncludesLyrebirdCtp() {
        val libDir = tmp.newFolder("lib")
        File(libDir, TorBridgeConfig.LIB_LYREBIRD).writeText("fake")
        val torrc = TorConfigWriter.write(
            dataDirectory = tmp.newFolder("tor").absolutePath,
            preferences = TunnelPreferences(
                torBridges = "obfs4 192.0.2.1:443 FPR cert=x iat-mode=0",
            ),
            nativeLibraryDir = libDir.absolutePath,
        )
        assertTrue(torrc.contains("UseBridges 1"))
        assertTrue(torrc.contains("ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec "))
        assertFalse(torrc.contains("libobfs4proxy"))
    }
}
