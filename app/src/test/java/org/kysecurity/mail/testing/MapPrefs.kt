package org.kysecurity.mail.testing

import android.content.SharedPreferences

/** In-memory [SharedPreferences] holding strings only. As on a phone, a commit changes the memory and
 *  then writes all of it, and it can fail to: [onCommit] says whether this one reaches [disk]. */
internal class MapPrefs(private val onCommit: () -> Boolean = { true }) : SharedPreferences {
    private val map = java.util.concurrent.ConcurrentHashMap<String, Any>()

    @Volatile
    var disk: Map<String, Any> = emptyMap()
        private set

    override fun getAll(): Map<String, *> = map.toMap()
    override fun getString(key: String, defValue: String?) = map[key] as String? ?: defValue
    override fun getStringSet(key: String, defValues: MutableSet<String>?) = defValues
    override fun getInt(key: String, defValue: Int) = defValue
    override fun getLong(key: String, defValue: Long) = defValue
    override fun getFloat(key: String, defValue: Float) = defValue
    override fun getBoolean(key: String, defValue: Boolean) = defValue
    override fun contains(key: String) = map.containsKey(key)
    override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) = Unit
    override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener) = Unit

    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        val puts = mutableMapOf<String, String>()
        val removes = mutableSetOf<String>()
        var clear = false
        override fun putString(key: String, value: String?) = apply { if (value == null) removes += key else puts[key] = value }
        override fun putStringSet(key: String, values: MutableSet<String>?) = this
        override fun putInt(key: String, value: Int) = this
        override fun putLong(key: String, value: Long) = this
        override fun putFloat(key: String, value: Float) = this
        override fun putBoolean(key: String, value: Boolean) = this
        override fun remove(key: String) = apply { removes += key }
        override fun clear() = apply { clear = true }
        override fun commit(): Boolean {
            if (clear) map.clear()
            removes.forEach { map.remove(it) }
            map.putAll(puts)
            return onCommit().also { if (it) disk = map.toMap() }
        }
        override fun apply() { commit() }
    }
}
