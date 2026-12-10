package ltechnologies.onionphone.onionvpn.core.model.net

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Source invariant: every `OkHttpClient.Builder()` used for Tor/HTTPS must be
 * followed by [SecureTorHttp.applyTorClientHardening] (no redirects +
 * MODERN_TLS) — per OCCURRENCE, not per file: a second, un-hardened builder
 * added to an already-hardened file must fail this test. The definition site
 * ([SecureTorHttp] itself) declares the extension on the Builder receiver type
 * and contains no `Builder()` constructor call, so it is naturally exempt.
 */
class SecureTorHttpInvariantTest {
    @Test
    fun everyOkHttpBuilderAppliesTorHardening() {
        val root = File(".").canonicalFile.let { dir ->
            generateSequence(dir) { it.parentFile }
                .firstOrNull { File(it, "settings.gradle.kts").exists() }
                ?: dir
        }
        val ktFiles = root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { !it.path.contains("/build/") }
            .filter { !it.path.contains("/test/") } // production sources only
            .toList()

        fun countOccurrences(text: String, needle: String): Int =
            text.split(needle).size - 1

        val mismatches = mutableListOf<String>()
        var totalBuilders = 0
        for (f in ktFiles) {
            val text = f.readText()
            val builders = countOccurrences(text, "OkHttpClient.Builder()")
            if (builders == 0) continue
            totalBuilders += builders
            val hardeningCalls = countOccurrences(text, ".applyTorClientHardening()")
            if (hardeningCalls != builders) {
                mismatches.add(
                    "${f.relativeTo(root).path}: builders=$builders hardeningCalls=$hardeningCalls",
                )
            }
        }
        assertTrue("expected OkHttpClient.Builder usages", totalBuilders > 0)
        assertTrue(
            "OkHttp builder/hardening count mismatch per file:\n" +
                mismatches.joinToString("\n"),
            mismatches.isEmpty(),
        )
    }
}
