-- Optional storage for PdoCredentialTableRepository only.
CREATE TABLE `UserCredential` (
    `credential_id` VARBINARY(1023) NOT NULL PRIMARY KEY,
    `user_id` VARBINARY(255) NOT NULL,
    `credential` MEDIUMBLOB NOT NULL,
    KEY `user_credential_owner` (`user_id`)
) ENGINE=InnoDB;
