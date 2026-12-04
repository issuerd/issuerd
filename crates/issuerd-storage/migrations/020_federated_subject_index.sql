DO $$
BEGIN
    IF EXISTS (
        SELECT realm_id, attributes->>'jwt.credential.sub'
        FROM clients
        WHERE attributes->>'jwt.credential.sub' IS NOT NULL
        GROUP BY realm_id, attributes->>'jwt.credential.sub'
        HAVING COUNT(*) > 1
    ) THEN
        RAISE EXCEPTION 'duplicate federated client subjects require cleanup before migration 020';
    END IF;
END $$;

CREATE UNIQUE INDEX clients_federated_subject_unique
    ON clients (realm_id, (attributes->>'jwt.credential.sub') COLLATE "C")
    WHERE attributes->>'jwt.credential.sub' IS NOT NULL;
