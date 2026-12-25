package org.kysecurity.mail.contacts.device

import org.kysecurity.mail.ProcessState

/** As if the user had asked just now. */
internal suspend fun DeviceContactRepository.syncAll(): List<String> = syncAll(ProcessState.generation())

internal suspend fun DeviceContactAccountManager.ensureAccount(): Boolean = ensureAccount(ProcessState.generation())
