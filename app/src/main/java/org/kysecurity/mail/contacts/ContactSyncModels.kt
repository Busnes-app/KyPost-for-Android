package org.kysecurity.mail.contacts

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonTransformingSerializer

/** Matches Mobile_Contact_Sync.md's Contact JSON shape exactly. */
@Serializable
data class ContactDto(
    val uid: String = "",
    val rev: Long = 0,
    val deleted: Boolean = false,
    val createdAt: String? = null,
    val updatedAt: String? = null,
    val fn: String = "",
    val givenName: String? = null,
    val familyName: String? = null,
    val middleName: String? = null,
    val prefix: String? = null,
    val suffix: String? = null,
    val nickname: String? = null,
    val org: String? = null,
    val title: String? = null,
    val notes: String? = null,
    val birthday: String? = null,
    val emails: List<ContactFieldDto> = emptyList(),
    val phones: List<ContactFieldDto> = emptyList(),
    val addresses: List<ContactAddressDto> = emptyList(),
    val groupIDs: List<String> = emptyList(),
    val photoRef: String? = null,
    val pgpKey: String? = null,
    /** Outbox-only consent for a Bring replay; never adopted from synced contact rows. */
    val omitUnusableKey: Boolean = false,
    val ims: List<ContactImDto> = emptyList(),
    val websites: List<ContactUrlDto> = emptyList(),
    val relations: List<ContactRelationDto> = emptyList(),
    val events: List<ContactEventDto> = emptyList(),
    val phoneticGivenName: String? = null,
    val phoneticFamilyName: String? = null,
    val department: String? = null,
    val customFields: List<ContactCustomFieldDto> = emptyList(),
    val pronouns: String? = null,
    val isSelf: Boolean = false,
)

@Serializable
data class ContactFieldDto(
    val label: String? = null,
    val value: String = "",
)

@Serializable
data class ContactAddressDto(
    val label: String? = null,
    val street: String? = null,
    val city: String? = null,
    val region: String? = null,
    val postalCode: String? = null,
    val country: String? = null,
)

@Serializable
data class ContactImDto(
    val service: String? = null,
    val label: String? = null,
    val value: String = "",
)

@Serializable
data class ContactUrlDto(
    val label: String? = null,
    val value: String = "",
)

@Serializable
data class ContactRelationDto(
    val label: String? = null,
    val name: String = "",
)

@Serializable
data class ContactEventDto(
    val label: String? = null,
    val date: String = "",
)

@Serializable
data class ContactCustomFieldDto(
    val label: String = "",
    val value: String = "",
)

/** Refuses a row, and with it the whole reply, that lacks the one descriptive field the server always
 *  sends ([field], which may be empty). See [ContactSyncPullResponseDto.isComplete]. */
internal abstract class CompleteRow<T : Any>(rows: KSerializer<T>, private val field: String) :
    JsonTransformingSerializer<T>(rows) {
    override fun transformDeserialize(element: JsonElement): JsonElement =
        if (element is JsonObject && field !in element) throw SerializationException("A row without $field") else element
}

internal object ChangedContact : CompleteRow<ContactDto>(ContactDto.serializer(), "fn")

/** [isComplete] decides whether a reply may change anything here. */
@Serializable
data class ContactSyncPullResponseDto(
    val cursor: Long,
    val tooOld: Boolean,
    /** Both lists are absent exactly when [tooOld]. */
    val changed: List<@Serializable(with = ChangedContact::class) ContactDto>? = null,
    val deleted: List<ContactDto>? = null,
) {
    /** False for a reply missing what a sync relies on. It is then no acknowledgement of a push and
     *  no statement about which contacts exist, so nothing is cleared or deleted because of it.
     *
     *  A row needs `uid`, `rev` and `fn`; [ChangedContact] refuses one without `fn` before this is asked.
     *  Nothing else can be required: the server leaves out what is empty (`omitempty`), so a missing list
     *  or key means that the contact has none, and refusing such a row would block the sync for good. */
    fun isComplete(): Boolean = cursor >= 0 && (
        tooOld || (
            changed != null && deleted != null &&
                changed.all { it.uid.isNotBlank() && it.rev > 0 && !it.deleted } &&
                deleted.all { it.uid.isNotBlank() && it.deleted }
            )
        )
}

@Serializable
data class ContactSyncPushRequestDto(
    val baseCursor: Long,
    val changes: List<ContactDto>,
)

@Serializable
data class ContactDedupeReportDto(
    val mergedCount: Int = 0,
    val groups: List<ContactDedupeGroupDto> = emptyList(),
)

@Serializable
data class ContactDedupeGroupDto(
    val survivor: String = "",
    val absorbed: List<String> = emptyList(),
)
