CREATE TEMP TABLE spiffe_duplicate_subject_guard (
    reason TEXT NOT NULL UNIQUE
);

INSERT INTO spiffe_duplicate_subject_guard (reason)
SELECT 'duplicate federated client subjects require cleanup before migration 021'
FROM clients
WHERE json_extract(attributes, '$."jwt.credential.sub"') IS NOT NULL
GROUP BY realm_id, json_extract(attributes, '$."jwt.credential.sub"')
HAVING COUNT(*) > 1
LIMIT 1;

DROP TABLE spiffe_duplicate_subject_guard;

CREATE UNIQUE INDEX clients_federated_subject_unique
    ON clients (realm_id, json_extract(attributes, '$."jwt.credential.sub"'))
    WHERE json_extract(attributes, '$."jwt.credential.sub"') IS NOT NULL;
