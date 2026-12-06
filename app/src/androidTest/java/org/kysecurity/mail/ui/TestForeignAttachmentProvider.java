package org.kysecurity.mail.ui;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Deterministic foreign {@link ContentProvider} owned by the instrumentation test APK
 * ({@code ${applicationId}.test}). Written in plain Java because Android hosts this provider in
 * the standalone {@code .test} process, whose classpath contains only the test APK and the
 * platform bootclasspath (not the app APK's {@code kotlin-stdlib}).
 */
public final class TestForeignAttachmentProvider extends ContentProvider {

    private static final String PARAM_TEXT = "text";
    private static final String PARAM_SIZE = "size";
    private static final String PARAM_MIME = "mime";

    public static String authority(Context testContext) {
        return testContext.getPackageName() + ".foreign_attachment_test";
    }

    public static Uri textUri(Context testContext, String name, String text) {
        return new Uri.Builder()
            .scheme("content")
            .authority(authority(testContext))
            .appendPath(name)
            .appendQueryParameter(PARAM_TEXT, text)
            .appendQueryParameter(PARAM_MIME, "text/plain")
            .build();
    }

    public static Uri textUri(Context testContext, String name) {
        return textUri(testContext, name, "public");
    }

    public static Uri zeroesUri(Context testContext, String name, int sizeBytes) {
        return new Uri.Builder()
            .scheme("content")
            .authority(authority(testContext))
            .appendPath(name)
            .appendQueryParameter(PARAM_SIZE, Integer.toString(sizeBytes))
            .appendQueryParameter(PARAM_MIME, "application/octet-stream")
            .build();
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(
        Uri uri,
        String[] projection,
        String selection,
        String[] selectionArgs,
        String sortOrder
    ) {
        String[] cols = projection != null
            ? projection
            : new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE };
        String name = uri.getLastPathSegment();
        if (name == null) name = "attachment";
        long size = payloadSize(uri);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = name;
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = size;
            }
        }
        MatrixCursor cursor = new MatrixCursor(cols, 1);
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        String mime = uri.getQueryParameter(PARAM_MIME);
        return mime != null ? mime : "text/plain";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        String text = uri.getQueryParameter(PARAM_TEXT);
        final byte[] payload = text != null ? text.getBytes(StandardCharsets.UTF_8) : null;
        final long total = payload != null ? payload.length : payloadSize(uri);
        return openPipeHelper(
            uri,
            getType(uri),
            (Bundle) null,
            null,
            new PipeDataWriter<Void>() {
                @Override
                public void writeDataToPipe(
                    ParcelFileDescriptor output,
                    Uri pipeUri,
                    String mimeType,
                    Bundle opts,
                    Void args
                ) {
                    try {
                        FileOutputStream out = new FileOutputStream(output.getFileDescriptor());
                        if (payload != null) {
                            out.write(payload);
                        } else {
                            byte[] chunk = new byte[64 * 1024];
                            long remaining = total;
                            while (remaining > 0L) {
                                int n = (int) Math.min(remaining, chunk.length);
                                out.write(chunk, 0, n);
                                remaining -= n;
                            }
                        }
                        out.flush();
                    } catch (IOException ignored) {
                        // Reader closed early (e.g., over budget).
                    }
                }
            }
        );
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }

    private static long payloadSize(Uri uri) {
        String text = uri.getQueryParameter(PARAM_TEXT);
        if (text != null) {
            return text.getBytes(StandardCharsets.UTF_8).length;
        }
        String sizeParam = uri.getQueryParameter(PARAM_SIZE);
        if (sizeParam != null) {
            try {
                return Long.parseLong(sizeParam);
            } catch (NumberFormatException ignored) {
                return 0L;
            }
        }
        return 0L;
    }
}
