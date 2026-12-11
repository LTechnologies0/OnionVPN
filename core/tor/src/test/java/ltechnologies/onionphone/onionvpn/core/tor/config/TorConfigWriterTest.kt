package ltechnologies.onionphone.onionvpn.core.tor.config

import ltechnologies.onionphone.onionvpn.core.model.TunnelEndpoints
import ltechnologies.onionphone.onionvpn.core.model.TunnelPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TorConfigWriterTest {
    @Test
    fun streamIsolation_appsWithoutDestPort_keepAlive_mobileGuards() {
        val torrc = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            socksPort = 1111,
            dnsCryptSocksPort = 2222,
            probeSocksPort = 3333,
            openVpnSocksPort = 6666,
            httpTunnelPort = 5555,
            dnsPort = 4444,
            preferences = TunnelPreferences(
                torMaxCircuitDirtinessSec = 600,
                openVpnOverTorEnabled = true,
            ),
        )

        assertTrue(torrc.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:1111"))
        assertTrue(torrc.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:2222"))
        assertTrue(torrc.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:3333"))
        assertTrue(torrc.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:6666"))
        assertTrue(torrc.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_APPS}"))
        assertTrue(torrc.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_DNSCRYPT}"))
        assertTrue(torrc.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_PROBE}"))
        assertTrue(torrc.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_OPENVPN}"))
        assertTrue(torrc.contains("IsolateClientAddr")) // DNSCrypt / probe SessionGroups
        assertTrue(torrc.contains("IsolateClientProtocol"))
        assertTrue(torrc.contains("IsolateDestAddr"))
        assertTrue(torrc.contains("IsolateSOCKSAuth"))
        assertTrue(torrc.contains("MaxClientCircuitsPending 96"))
        assertTrue(torrc.contains("MaxCircuitDirtiness 600"))
        assertTrue(torrc.contains("NumEntryGuards 2"))
        assertTrue(torrc.contains("NumPrimaryGuards 2"))
        assertTrue(torrc.contains("DormantClientTimeout 30 minutes"))
        assertTrue(torrc.contains("KeepalivePeriod 150"))

        val appLine = torrc.lineSequence().first {
            it.startsWith("SOCKSPort ") &&
                it.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_APPS}")
        }
        assertTrue(
            "KeepAliveIsolateSOCKSAuth required for per-UID strong isolation tokens",
            appLine.contains("KeepAliveIsolateSOCKSAuth"),
        )
        assertFalse(
            "Apps SocksPort: IsolateClientAddr is a dead axis (all clients are 127.0.0.1)",
            appLine.contains("IsolateClientAddr"),
        )
        assertTrue(
            "IPv6Traffic required for onion/IPv6; PreferIPv6 must stay off (exit AAAA SSL stalls)",
            appLine.contains("IPv6Traffic") && !appLine.contains("PreferIPv6"),
        )
        assertFalse(
            "Apps SocksPort must omit IsolateDestPort (circuit storm / Whonix #3455)",
            appLine.contains("IsolateDestPort"),
        )
        assertFalse(
            "Apps SocksPort must omit IsolateDestAddr (per-host circuit storm on mobile)",
            appLine.contains("IsolateDestAddr"),
        )
        val dnsCryptLine = torrc.lineSequence().first {
            it.startsWith("SOCKSPort ") &&
                it.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_DNSCRYPT}")
        }
        assertTrue(dnsCryptLine.contains("KeepAliveIsolateSOCKSAuth"))
        assertTrue(dnsCryptLine.contains("IsolateDestPort"))
        assertTrue(torrc.contains("SafeSocks 0"))
        assertTrue(torrc.contains("TestSocks 0"))
        assertTrue(torrc.contains("HTTPTunnelPort 0"))
        assertTrue(torrc.contains("AutomapHostsOnResolve 1"))
        assertTrue(torrc.contains("AutomapHostsSuffixes .onion,.exit"))
        assertTrue(torrc.contains("VirtualAddrNetwork 10.192.0.0/10"))
        assertTrue(torrc.contains("DNSPort ${TunnelEndpoints.LOOPBACK}:4444"))
    }

    @Test
    fun mitmHardening_rejectInternal_safeLogging_refuseUnknownExits() {
        val torrc = TorConfigWriter.write(dataDirectory = "/tmp/tor")
        assertTrue(torrc.contains("ClientRejectInternalAddresses 1"))
        assertTrue(torrc.contains("SafeLogging 1"))
        assertTrue(torrc.contains("RefuseUnknownExits 1"))
        assertTrue(torrc.contains("AllowNonRFC953Hostnames 0"))
        assertTrue(torrc.contains("ClientPreferIPv6ORPort 0"))
        assertTrue(torrc.contains("RejectPlaintextPorts 23,109"))
        assertFalse(torrc.contains("GeoIPExcludeUnknown"))
        assertTrue(torrc.contains("CookieAuthentication 1"))
        assertTrue(torrc.contains("ControlSocket "))
        assertTrue(torrc.contains(TorConfigWriter.CONTROL_SOCKET_NAME))
        assertTrue(torrc.contains(TorConfigWriter.COOKIE_FILE_NAME))
    }

    /** Torrc audit #1: embedded newlines must never reach the torrc file. */
    @Test
    fun nodeList_injectionRejected() {
        val lf = 10.toChar()
        val cr = 13.toChar()
        val bs = 92.toChar()
        val attempts = listOf(
            "{us}$lf" + "ORPort 9001",
            "{us}$cr${lf}ControlPort 9051",
            "{us}, {de}$lf" + "SocksPolicy accept *",
            "{us} # comment",
            "{us}\",\"{de}",
            "{us}$bs",
            "{us}$bs${lf}ORPort 9001",
            "{usa}",
            "{u}",
            "not a node!",
            "{us} ORPort",
        )
        for (bad in attempts) {
            assertThrows("should reject: $bad", Exception::class.java) {
                TorConfigWriter.validateNodeList(bad, "EntryNodes")
            }
            // And through the full writer (the actual sink).
            assertThrows("writer should reject: $bad", Exception::class.java) {
                TorConfigWriter.write(
                    dataDirectory = "/tmp/tor",
                    preferences = TunnelPreferences(torEntryNodes = bad),
                )
            }
        }
    }

    /** Torrc audit #1: legitimate node forms pass and canonicalize. */
    @Test
    fun nodeList_validFormsPass() {
        assertEquals("", TorConfigWriter.validateNodeList("  ", "ExitNodes"))
        assertEquals("{us},{de}", TorConfigWriter.validateNodeList(" {us} , {de} ", "ExitNodes"))
        assertEquals("{??}", TorConfigWriter.validateNodeList("{??}", "ExcludeNodes"))
        assertEquals("!{ru}", TorConfigWriter.validateNodeList("!{ru}", "ExcludeNodes"))
        val fp = "\$" + "A".repeat(40)
        assertEquals(fp, TorConfigWriter.validateNodeList(fp, "EntryNodes"))
        assertEquals("$fp~Guard1", TorConfigWriter.validateNodeList("$fp~Guard1", "EntryNodes"))
        assertEquals("SomeGuard", TorConfigWriter.validateNodeList("SomeGuard", "EntryNodes"))
        assertEquals("1.2.3.4", TorConfigWriter.validateNodeList("1.2.3.4", "ExcludeNodes"))
        // Audit ADR-4: ordered ranges (incl. equal endpoints, high-bit IPv4) pass.
        assertEquals(
            "10.0.0.1-10.0.0.9",
            TorConfigWriter.validateNodeList("10.0.0.1-10.0.0.9", "ExcludeNodes"),
        )
        assertEquals(
            "1.2.3.4-1.2.3.4",
            TorConfigWriter.validateNodeList("1.2.3.4-1.2.3.4", "ExcludeNodes"),
        )
        assertEquals(
            "200.0.0.1-220.0.0.9",
            TorConfigWriter.validateNodeList("200.0.0.1-220.0.0.9", "ExcludeNodes"),
        )
        assertEquals(
            "2001:db8::1-2001:db8::ffff",
            TorConfigWriter.validateNodeList("2001:db8::1-2001:db8::ffff", "ExcludeNodes"),
        )
        assertEquals(
            "2001:db8::/32",
            TorConfigWriter.validateNodeList("2001:db8::/32", "ExcludeNodes"),
        )
        assertEquals("10.0.0.0/8", TorConfigWriter.validateNodeList("10.0.0.0/8", "ExcludeNodes"))
        assertEquals(
            "1.2.3.4-1.2.3.9",
            TorConfigWriter.validateNodeList("1.2.3.4-1.2.3.9", "ExcludeNodes"),
        )
        assertEquals(
            "2001:db8::1",
            TorConfigWriter.validateNodeList("2001:db8::1", "ExcludeNodes"),
        )
        assertEquals(
            "2001:db8::/32",
            TorConfigWriter.validateNodeList("2001:db8::/32", "ExcludeNodes"),
        )
        // Full writer emits validated lines.
        val torrc = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(
                torEntryNodes = "{us},{de}",
                torExcludeNodes = "!{ru}",
            ),
        )
        assertTrue(torrc.contains("EntryNodes {us},{de}"))
        assertTrue(torrc.contains("ExcludeNodes !{ru}"))
    }

    /** Audit ADR-4: reversed IP ranges (start > end) fail closed. */
    @Test
    fun nodeList_reversedRangesRejected() {
        val reversed = listOf(
            "10.0.0.9-10.0.0.1",
            "!10.0.0.9-10.0.0.1",
            "220.0.0.9-200.0.0.1", // high-bit first octet: unsigned compare
            "2001:db8::ffff-2001:db8::1",
            "[2001:db8::ffff]-[2001:db8::1]",
        )
        for (token in reversed) {
            assertThrows("should reject reversed range: $token", Exception::class.java) {
                TorConfigWriter.validateNodeList(token, "ExcludeNodes")
            }
        }
        // CIDR forms are not ranges — unchanged acceptance.
        assertEquals(
            "10.0.0.0/8",
            TorConfigWriter.validateNodeList("10.0.0.0/8", "ExcludeNodes"),
        )
        assertEquals(
            "2001:db8::/32",
            TorConfigWriter.validateNodeList("2001:db8::/32", "ExcludeNodes"),
        )
    }

    /** Torrc audit #1: hazard characters in interpolated paths fail closed. */
    @Test
    fun write_hazardPathRejected() {
        val lf = 10.toChar()
        assertThrows(Exception::class.java) {
            TorConfigWriter.write(dataDirectory = "/tmp/tor$lf" + "ORPort 9001")
        }
        assertThrows(Exception::class.java) {
            TorConfigWriter.write(dataDirectory = "/tmp/tor#x")
        }
    }

    /** Torrc audit #2: GeoIP lines gated on plausible database sizes. */
    @Test
    fun geoIp_sizeGate() {
        val dir = java.nio.file.Files.createTempDirectory("onionvpn-torrc-geoip").toFile()
        try {
            // Tiny/truncated seeds are never emitted.
            java.io.File(dir, TorConfigWriter.GEOIP_FILE_NAME).writeBytes(ByteArray(12))
            java.io.File(dir, TorConfigWriter.GEOIP6_FILE_NAME).writeBytes(ByteArray(12))
            val small = TorConfigWriter.write(dataDirectory = dir.absolutePath)
            assertFalse(small.contains("GeoIPFile "))
            assertFalse(small.contains("GeoIPv6File "))

            // Full-size databases are emitted.
            java.io.File(dir, TorConfigWriter.GEOIP_FILE_NAME)
                .writeBytes(ByteArray(TorConfigWriter.GEOIP_MIN_BYTES.toInt()))
            java.io.File(dir, TorConfigWriter.GEOIP6_FILE_NAME)
                .writeBytes(ByteArray(TorConfigWriter.GEOIP6_MIN_BYTES.toInt()))
            val full = TorConfigWriter.write(dataDirectory = dir.absolutePath)
            assertTrue(full.contains("GeoIPFile "))
            assertTrue(full.contains("GeoIPv6File "))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** Torrc audit #4: timing prefs coerced to shared bounds at the sink. */
    @Test
    fun circuitTiming_coercedToSharedBounds() {
        val high = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(
                torNewCircuitPeriodSec = 86_400,
                torMaxCircuitDirtinessSec = 86_400,
            ),
        )
        assertTrue(high.contains("NewCircuitPeriod 3600"))
        assertTrue(high.contains("MaxCircuitDirtiness 7200"))

        val low = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(
                torNewCircuitPeriodSec = 0,
                torMaxCircuitDirtinessSec = -5,
            ),
        )
        assertTrue(low.contains("NewCircuitPeriod 10"))
        assertTrue(low.contains("MaxCircuitDirtiness 60"))

        assertEquals(3_600, TorConfigWriter.coerceNewCircuitPeriodSec(86_400))
        assertEquals(10, TorConfigWriter.coerceNewCircuitPeriodSec(1))
        assertEquals(7_200, TorConfigWriter.coerceMaxCircuitDirtinessSec(999_999))
        assertEquals(60, TorConfigWriter.coerceMaxCircuitDirtinessSec(0))
    }

    /** Torrc audit #4: listener ports must be in range and distinct. */
    @Test
    fun write_portValidation() {
        assertThrows(IllegalArgumentException::class.java) {
            TorConfigWriter.write(dataDirectory = "/tmp/tor", socksPort = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            TorConfigWriter.write(dataDirectory = "/tmp/tor", socksPort = 70_000)
        }
        assertThrows(IllegalArgumentException::class.java) {
            TorConfigWriter.write(
                dataDirectory = "/tmp/tor",
                socksPort = 1111,
                dnsCryptSocksPort = 1111,
            )
        }
    }

    /** Torrc audit #5: user fragment validated, emitted last, denies invariants. */
    @Test
    fun userFragment_validAppendedLast_deniedKeysRejected() {
        assertEquals("", TorConfigWriter.validateUserFragment("  \n "))
        val ok = TorConfigWriter.validateUserFragment("# mine\nNewCircuitPeriod 45\nExitNodes {us}\n")
        assertTrue(ok.contains("NewCircuitPeriod 45"))
        assertTrue(ok.contains("ExitNodes {us}"))

        // Full writer: fragment present and after generated node lines.
        val torrc = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(
                torEntryNodes = "{de}",
                torrcUserFragment = "NewCircuitPeriod 45",
            ),
        )
        val fragAt = torrc.indexOf("NewCircuitPeriod 45")
        val entryAt = torrc.indexOf("EntryNodes {de}")
        assertTrue(fragAt > entryAt && entryAt >= 0)

        val bs = 92.toChar()
        val bad = listOf(
            "SOCKSPort 127.0.0.1:9999",
            "socksport 127.0.0.1:9999",
            "Socks_Port 127.0.0.1:9999",
            "ControlSocket /tmp/x",
            "CONTROLPORT 9051",
            "CookieAuthentication 0",
            "DataDirectory /tmp/evil",
            "Log notice file /tmp/x.log",
            "ClientTransportPlugin obfs4 exec /bin/true",
            "Bridge obfs4 192.0.2.1:443 FPR",
            "UseBridges 0",
            "__OwningControllerProcess 1234",
            "DisableNetwork 1",
            "TestingTorNetwork 1",
            "RunAsDaemon 1",
            "DataDirectoryGroupReadable 1",
            "ControlSocketsGroupWritable 1",
            "GeoIPFile /tmp/geoip",
            "ORPort 9001",
            "%include /tmp/evil.torrc",
            "NewCircuitPeriod 45$bs",
            "123abc value", // key may not start with a digit
            "=value", // no key at all
        )
        for (line in bad) {
            assertThrows("should reject fragment: $line", Exception::class.java) {
                TorConfigWriter.validateUserFragment(line)
            }
        }
        // And through the full writer (corrupted persisted prefs defense).
        assertThrows(Exception::class.java) {
            TorConfigWriter.write(
                dataDirectory = "/tmp/tor",
                preferences = TunnelPreferences(torrcUserFragment = "SOCKSPort 127.0.0.1:9999"),
            )
        }
    }

    /** Torrc audit #6: spawn-hardening pins always emitted. */
    @Test
    fun hardeningPins_present() {
        val torrc = TorConfigWriter.write(dataDirectory = "/tmp/tor")
        for (pin in listOf(
            "RunAsDaemon 0",
            "ORPort 0",
            "DirPort 0",
            "TestingTorNetwork 0",
            "DisableNetwork 0",
            "DataDirectoryGroupReadable 0",
            "CookieAuthFileGroupReadable 0",
            "ControlSocketsGroupWritable 0",
            "ClientOnly 1",
            "DormantCanceledByStartup 0",
        )) {
            assertTrue("missing pin: $pin", torrc.contains("\n$pin\n") || torrc.startsWith("$pin\n"))
        }
    }

    /** Torrc audit #10: StrictNodes emitted once; 1 iff ExcludeNodes set. */
    @Test
    fun strictNodes_emittedOnce_excludeOnly() {
        fun strictLines(torrc: String): List<String> =
            torrc.lineSequence().filter { it.startsWith("StrictNodes ") }.toList()

        val none = TorConfigWriter.write(dataDirectory = "/tmp/tor")
        assertEquals(listOf("StrictNodes 0"), strictLines(none))

        val entryOnly = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(torEntryNodes = "{us}", torExitNodes = "{de}"),
        )
        assertEquals(listOf("StrictNodes 0"), strictLines(entryOnly))

        val withExclude = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            preferences = TunnelPreferences(torExcludeNodes = "{ru}"),
        )
        assertEquals(listOf("StrictNodes 1"), strictLines(withExclude))
        assertTrue(withExclude.contains("ExcludeNodes {ru}"))
    }

    /** Torrc audit #11: OVPN SOCKSPort emitted only when OVPN-over-Tor enabled. */
    @Test
    fun ovpnSocksPort_emittedOnlyWhenEnabled() {
        val disabled = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            openVpnSocksPort = 6666,
            preferences = TunnelPreferences(openVpnOverTorEnabled = false),
        )
        assertFalse(disabled.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_OPENVPN}"))
        assertFalse(disabled.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:6666"))

        val enabled = TorConfigWriter.write(
            dataDirectory = "/tmp/tor",
            openVpnSocksPort = 6666,
            preferences = TunnelPreferences(openVpnOverTorEnabled = true),
        )
        assertTrue(enabled.contains("SOCKSPort ${TunnelEndpoints.LOOPBACK}:6666"))
        assertTrue(enabled.contains("SessionGroup=${TunnelEndpoints.SESSION_GROUP_OPENVPN}"))
    }

    /** Control audit #3: PID ownership emitted only when a PID is supplied. */
    @Test
    fun owningControllerProcess_emittedOnlyWithPid() {
        val withPid = TorConfigWriter.write(dataDirectory = "/tmp/tor", owningControllerPid = 4242)
        assertTrue(withPid.contains("__OwningControllerProcess 4242"))
        val without = TorConfigWriter.write(dataDirectory = "/tmp/tor")
        assertFalse(without.contains("__OwningControllerProcess"))
    }
}
