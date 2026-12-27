package org.kysecurity.mail.push

import android.app.Activity
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.appcompat.app.AlertDialog
import org.unifiedpush.android.connector.UnifiedPush
import org.unifiedpush.android.connector.data.ResolvedDistributor
import org.kysecurity.mail.security.showSecurely

/** Drives UnifiedPush distributor selection; the library shows its own picker when ambiguous. */
object UnifiedPushRegistrar {
    private const val DEFAULT_INSTANCE = "default"
    private const val CONNECTOR_DATABASE = "unifiedpush-connector"

    /** Stands in for an installed distributor: called instead of asking one for an endpoint. */
    @androidx.annotation.VisibleForTesting
    internal var registerForTest: (() -> Unit)? = null

    /** Whether any UnifiedPush distributor app is installed. */
    fun distributorInstalled(context: Context): Boolean =
        registerForTest != null || UnifiedPush.resolveDefaultDistributor(context) != ResolvedDistributor.NoneAvailable

    /** [onResult] reports selection only; the endpoint arrives later via onNewEndpoint. */
    fun beginRegistration(activity: Activity, onResult: (success: Boolean, error: String?) -> Unit) {
        registerForTest?.let {
            it()
            onResult(true, null)
            return
        }
        when (UnifiedPush.resolveDefaultDistributor(activity)) {
            is ResolvedDistributor.Found -> confirmAndRegister(activity, onResult)
            ResolvedDistributor.NoneAvailable -> onResult(
                false,
                "No UnifiedPush distributor installed (install ntfy or another distributor app first)",
            )
            ResolvedDistributor.ToSelect -> {
                AlertDialog.Builder(activity)
                    .setTitle("UnifiedPush")
                    .setMessage("Choose which app should deliver your push notifications.")
                    .setPositiveButton(android.R.string.ok) { _, _ -> confirmAndRegister(activity, onResult) }
                    .setNegativeButton(android.R.string.cancel) { _, _ -> onResult(false, null) }
                    .create()
                    .showSecurely()
            }
        }
    }

    private fun confirmAndRegister(activity: Activity, onResult: (success: Boolean, error: String?) -> Unit) {
        UnifiedPush.tryUseCurrentOrDefaultDistributor(activity) { success ->
            if (success) {
                UnifiedPush.register(activity, DEFAULT_INSTANCE)
            }
            onResult(success, if (success) null else "No distributor was selected")
        }
    }

    /** Asks the distributor that [unregister] kept for an endpoint; it arrives via onNewEndpoint. */
    fun registerAgain(context: Context) {
        if (UnifiedPush.getSavedDistributor(context) != null) UnifiedPush.register(context, DEFAULT_INSTANCE)
    }

    /** Unregisters from the distributor, freeing this app's slot with it. The endpoint can deliver nothing
     *  from here on: the library drops what comes for a registration it doesn't know. The library also
     *  forgets the distributor with its last registration, unless [keepDistributor]. */
    fun unregister(context: Context, keepDistributor: Boolean = false) {
        val distributor = if (keepDistributor) UnifiedPush.getSavedDistributor(context) else null
        UnifiedPush.unregister(context, DEFAULT_INSTANCE)
        distributor?.let { UnifiedPush.saveDistributor(context, it) }
        org.kysecurity.mail.security.SecurityWipe.transportCut(context, UNIFIED_PUSH_TRANSPORT)
    }

    /** Removes every row of the library's database, the WebPush private key and auth secret among them, and
     *  rewrites the file so none of it stays in free pages. The file itself stays: the library keeps it open
     *  for the life of the process, and could not register again in this one with the file gone. */
    fun clearConnectorStore(context: Context) {
        val file = context.getDatabasePath(CONNECTOR_DATABASE)
        if (!file.exists()) return
        runCatching {
            SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READWRITE).use { db ->
                val tables = db.rawQuery(
                    "SELECT name FROM sqlite_master WHERE type = 'table' " +
                        "AND name NOT LIKE 'sqlite_%' AND name != 'android_metadata'",
                    null,
                ).use { rows -> buildList { while (rows.moveToNext()) add(rows.getString(0)) } }
                db.beginTransaction()
                try {
                    tables.forEach { db.execSQL("DELETE FROM \"$it\"") }
                    db.setTransactionSuccessful()
                } finally {
                    db.endTransaction()
                }
                db.execSQL("VACUUM")
                db.rawQuery("PRAGMA wal_checkpoint(TRUNCATE)", null).use { it.moveToFirst() }
            }
        }.onFailure {
            // Then without the file: the key goes, and registering works again after the next start.
            android.util.Log.e("UnifiedPush", "Could not clear the connector's store; deleting it", it)
            runCatching { context.deleteDatabase(CONNECTOR_DATABASE) }
        }
    }
}
