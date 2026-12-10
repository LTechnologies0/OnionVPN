package ltechnologies.onionphone.onionvpn.core.tor.control.transport

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Control audit #1: `650 `-prefixed lines inside a 250+ data block are body data. */
class TorControlTransportDemuxTest {

    @Test
    fun asyncLinesDemuxOutsideDataBlocksOnly() {
        // Genuine async replies (idle, or between command and reply).
        assertTrue(TorControlTransport.isAsyncDemuxLine("650 CIRC 7 EXTENDED", inMultilineData = false))
        assertTrue(TorControlTransport.isAsyncDemuxLine("650-STREAM 9 NEW", inMultilineData = false))
        assertTrue(TorControlTransport.isAsyncDemuxLine("650 NOTICE hi", inMultilineData = false))

        // Inside a 250+ data block these are circuit/stream entries — body data.
        assertFalse(TorControlTransport.isAsyncDemuxLine("650 EXTENDED \$FP~nick", inMultilineData = true))
        assertFalse(TorControlTransport.isAsyncDemuxLine("650 SUCCEEDED 0.0.0.0 example.com", inMultilineData = true))
        assertFalse(TorControlTransport.isAsyncDemuxLine("650-CLOSED", inMultilineData = true))

        // Ordinary reply lines never demux.
        assertFalse(TorControlTransport.isAsyncDemuxLine("250 OK", inMultilineData = false))
        assertFalse(TorControlTransport.isAsyncDemuxLine("517 EXTENDED x", inMultilineData = false))
        assertFalse(TorControlTransport.isAsyncDemuxLine("250+circuit-status=", inMultilineData = false))
    }
}
