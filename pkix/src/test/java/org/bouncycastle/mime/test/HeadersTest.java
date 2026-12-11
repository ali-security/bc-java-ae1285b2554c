package org.bouncycastle.mime.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import junit.framework.TestCase;
import org.bouncycastle.mime.Headers;
import org.bouncycastle.util.Strings;

public class HeadersTest
    extends TestCase
{
    private Headers fromStream(String mime)
        throws IOException
    {
        return new Headers(new ByteArrayInputStream(Strings.toByteArray(mime)), "7bit");
    }

    /**
     * Continuation lines were joined with String concatenation, which copies the whole header so
     * far for each line, so parsing a folded header was quadratic in its length: a 1 MB header block
     * of short continuation lines took about 17 seconds. The header block is the message's own
     * bytes and nothing bounds it, so this was attacker-controlled CPU.
     */
    public void testLongFoldedHeaderStaysLinear()
        throws IOException
    {
        int lines = 200000;
        StringBuilder sb = new StringBuilder("Content-Type: text/plain\r\nX-Folded: start\r\n");
        for (int i = 0; i < lines; i++)
        {
            sb.append(" 12345678\r\n");
        }
        sb.append("\r\nbody");

        long start = System.currentTimeMillis();

        Headers h = fromStream(sb.toString());

        long elapsed = System.currentTimeMillis() - start;

        // concatenating this is ~60s; appending it is milliseconds
        assertTrue("parsing took " + elapsed + "ms", elapsed < 10000L);

        String value = h.getValues("X-Folded")[0];
        assertEquals("start".length() + lines * 8, value.length());
        assertTrue(value.startsWith("start12345678"));
        assertTrue(value.endsWith("1234567812345678"));
        assertEquals("text/plain", h.getContentType());
    }

    /** The compatibility assertion: well-formed header blocks are unchanged. */
    public void testWellFormedHeadersUnchanged()
        throws IOException
    {
        Headers h = fromStream("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\";"
            + " boundary=\"----=_Part_1\"\r\n"
            + "Content-Transfer-Encoding: base64\r\n"
            + "Subject: a folded\r\n subject line\r\n"
            + "\r\nbody");

        assertEquals("multipart/signed", h.getContentType());
        assertTrue(h.isMultipart());
        assertEquals("----=_Part_1", h.getBoundary());
        assertEquals("base64", h.getContentTransferEncoding());
        // only the boundary is unquoted; other parameter values are returned as they appear
        assertEquals("\"application/pkcs7-signature\"", h.getContentTypeAttributes().get("protocol"));
        assertEquals("a foldedsubject line", h.getValues("Subject")[0]);

        Headers noContentType = fromStream("Subject: hello\r\n\r\nbody");

        assertEquals("text/plain", noContentType.getContentType());
        assertFalse(noContentType.isMultipart());
        assertEquals("7bit", noContentType.getContentTransferEncoding());
    }

    /**
     * A folded header followed by another header is completed when the next header starts, and the
     * builder is reset so nothing of it leaks into the following header.
     */
    public void testFoldedHeaderFollowedByAnotherHeader()
    {
        List<String> lines = new ArrayList<String>();
        lines.add("Content-Type: multipart/mixed;");
        lines.add("\tboundary=\"abcdef\"");
        lines.add("Content-Transfer-Encoding: base64");
        lines.add("X-Folded: one");
        lines.add("  two");
        lines.add("\tthree");
        lines.add("Subject: last");

        Headers h = new Headers(lines, "7bit");

        assertEquals("multipart/mixed", h.getContentType());
        assertTrue(h.isMultipart());
        assertEquals("abcdef", h.getBoundary());
        assertEquals("base64", h.getContentTransferEncoding());
        assertEquals("onetwothree", h.getValues("X-Folded")[0]);
        assertEquals("last", h.getValues("Subject")[0]);
    }
}
