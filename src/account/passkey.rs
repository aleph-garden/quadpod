//! The owner's passkeys: one record in [`super::GRAPH`] per passkey, holding
//! the serialised `webauthn_rs` credential, a label and a creation time.

use webauthn_rs::prelude::Passkey;

use oxigraph::model::Term;
use oxigraph::sparql::QuerySolution;

use crate::sparql;
use crate::store::SparqlStore;

use super::{
    AccountError, CREATED, GRAPH, LABEL, PASSKEY, PASSKEY_RECORD_PREFIX, RDF_TYPE,
    WEBAUTHN_CREDENTIAL,
};

/// One stored passkey.
#[derive(Debug, Clone)]
pub struct PasskeyRecord {
    /// Stable for the life of the record; names it for removal.
    pub id: uuid::Uuid,
    /// The name the owner gave the passkey.
    pub label: String,
    /// When the record was added, as an `xsd:dateTime` lexical form.
    pub created: String,
    pub passkey: Passkey,
}

/// Store `passkey` under `label` and return the new record's ID. The
/// account holds any number of passkeys.
pub async fn add_passkey(
    store: &dyn SparqlStore,
    label: &str,
    passkey: &Passkey,
) -> Result<uuid::Uuid, AccountError> {
    let id = uuid::Uuid::new_v4();
    let subject = format!("{PASSKEY_RECORD_PREFIX}{id}");
    let credential = serde_json::to_string(passkey)
        .map_err(|e| AccountError::Malformed(format!("passkey does not serialise: {e}")))?;
    let credential = literal(credential);
    let label = literal(label.to_owned());
    store
        .update(&format!(
            "INSERT {{ GRAPH <{GRAPH}> {{ \
               <{subject}> <{RDF_TYPE}> <{PASSKEY}> ; \
                 <{WEBAUTHN_CREDENTIAL}> {credential} ; \
                 <{LABEL}> {label} ; \
                 <{CREATED}> ?now \
             }} }} WHERE {{ BIND (NOW() AS ?now) }}"
        ))
        .await?;
    Ok(id)
}

/// Every stored passkey, oldest first.
pub async fn passkeys(store: &dyn SparqlStore) -> Result<Vec<PasskeyRecord>, AccountError> {
    let solutions = store
        .query_solutions(&format!(
            "SELECT ?s ?credential ?label ?created WHERE {{ GRAPH <{GRAPH}> {{ \
               ?s <{RDF_TYPE}> <{PASSKEY}> ; \
                 <{WEBAUTHN_CREDENTIAL}> ?credential ; \
                 <{LABEL}> ?label ; \
                 <{CREATED}> ?created \
             }} }} ORDER BY ?created ?s"
        ))
        .await?;
    solutions.iter().map(record).collect()
}

/// Replace the stored credential of the passkey record `id` with `passkey`,
/// keeping its label and creation time. A sign-in stores the counter and
/// backup state its assertion reported this way. Updating a record that no
/// longer exists changes nothing.
pub async fn update_passkey(
    store: &dyn SparqlStore,
    id: uuid::Uuid,
    passkey: &Passkey,
) -> Result<(), AccountError> {
    let subject = format!("{PASSKEY_RECORD_PREFIX}{id}");
    let credential = serde_json::to_string(passkey)
        .map_err(|e| AccountError::Malformed(format!("passkey does not serialise: {e}")))?;
    let credential = literal(credential);
    store
        .update(&format!(
            "DELETE {{ GRAPH <{GRAPH}> {{ <{subject}> <{WEBAUTHN_CREDENTIAL}> ?old }} }} \
             INSERT {{ GRAPH <{GRAPH}> {{ <{subject}> <{WEBAUTHN_CREDENTIAL}> {credential} }} }} \
             WHERE {{ GRAPH <{GRAPH}> {{ <{subject}> <{RDF_TYPE}> <{PASSKEY}> ; <{WEBAUTHN_CREDENTIAL}> ?old }} }}"
        ))
        .await?;
    Ok(())
}

/// Remove the passkey record `id`. Refused with
/// [`AccountError::LastCredential`] when it is the account's only
/// credential, and with [`AccountError::NoSuchCredential`] when no passkey
/// has that ID.
pub async fn remove_passkey(store: &dyn SparqlStore, id: uuid::Uuid) -> Result<(), AccountError> {
    super::remove_credential(store, &format!("{PASSKEY_RECORD_PREFIX}{id}")).await
}

fn literal(value: String) -> sparql::Literal {
    sparql::Literal::new(&oxigraph::model::Literal::new_simple_literal(value))
}

/// One solution of the query in [`passkeys`], as a record.
fn record(s: &QuerySolution) -> Result<PasskeyRecord, AccountError> {
    let text = |var: &str| match s.get(var) {
        Some(Term::Literal(l)) => Ok(l.value().to_owned()),
        other => Err(AccountError::Malformed(format!(
            "passkey {var} is not a literal: {other:?}"
        ))),
    };
    let id = match s.get("s") {
        Some(Term::NamedNode(n)) => n
            .as_str()
            .strip_prefix(PASSKEY_RECORD_PREFIX)
            .and_then(|id| uuid::Uuid::parse_str(id).ok()),
        _ => None,
    }
    .ok_or_else(|| AccountError::Malformed("passkey record has no ID".into()))?;
    let passkey = serde_json::from_str(&text("credential")?)
        .map_err(|e| AccountError::Malformed(format!("passkey {id}: {e}")))?;
    Ok(PasskeyRecord {
        id,
        label: text("label")?,
        created: text("created")?,
        passkey,
    })
}

/// A syntactically valid passkey for tests: `webauthn_rs` builds a real one
/// only from a registration ceremony, and storing it needs nothing beyond its
/// serialised form. `seed` varies the credential ID and the key.
#[cfg(test)]
pub(crate) fn test_passkey(seed: u8) -> Passkey {
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    serde_json::from_value(serde_json::json!({ "cred": {
        "cred_id": b64(&[seed; 16]),
        "cred": { "type_": "ES256", "key": { "EC_EC2": {
            "curve": "SECP256R1", "x": b64(&[seed ^ 0x5a; 32]), "y": b64(&[seed ^ 0xa5; 32]),
        } } },
        "counter": 0,
        "transports": null,
        "user_verified": true,
        "backup_eligible": false,
        "backup_state": false,
        "registration_policy": "required",
        "extensions": {},
        "attestation": { "data": "None", "metadata": "None" },
        "attestation_format": "none",
    } }))
    .expect("the test passkey matches webauthn_rs's serialised form")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{has_credential, remove_password, set_password};
    use crate::store::OxigraphStore;

    fn json(p: &Passkey) -> serde_json::Value {
        serde_json::to_value(p).unwrap()
    }

    #[tokio::test]
    async fn a_record_round_trips() {
        let store = OxigraphStore::in_memory().unwrap();
        let passkey = test_passkey(1);
        let id = add_passkey(&store, "laptop \"work\"", &passkey)
            .await
            .unwrap();
        let records = passkeys(&store).await.unwrap();
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.id, id);
        assert_eq!(r.label, "laptop \"work\"");
        assert_eq!(json(&r.passkey), json(&passkey));
        assert_eq!(r.passkey.cred_id(), passkey.cred_id());
        assert!(
            r.created.starts_with("20"),
            "an xsd:dateTime: {}",
            r.created
        );
    }

    #[tokio::test]
    async fn passkeys_list_in_the_order_they_were_added() {
        let store = OxigraphStore::in_memory().unwrap();
        for (seed, label) in [(1, "first"), (2, "second"), (3, "third")] {
            add_passkey(&store, label, &test_passkey(seed))
                .await
                .unwrap();
        }
        let labels: Vec<String> = passkeys(&store)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.label)
            .collect();
        assert_eq!(labels, ["first", "second", "third"]);
    }

    #[tokio::test]
    async fn removing_one_of_several_passkeys_keeps_the_others() {
        let store = OxigraphStore::in_memory().unwrap();
        let a = add_passkey(&store, "a", &test_passkey(1)).await.unwrap();
        let b = add_passkey(&store, "b", &test_passkey(2)).await.unwrap();
        remove_passkey(&store, a).await.unwrap();
        let left: Vec<uuid::Uuid> = passkeys(&store)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(left, [b]);
    }

    #[tokio::test]
    async fn removing_an_unknown_passkey_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        add_passkey(&store, "a", &test_passkey(1)).await.unwrap();
        add_passkey(&store, "b", &test_passkey(2)).await.unwrap();
        let err = remove_passkey(&store, uuid::Uuid::new_v4())
            .await
            .unwrap_err();
        assert!(matches!(err, AccountError::NoSuchCredential), "{err}");
    }

    #[tokio::test]
    async fn the_only_passkey_cannot_be_removed() {
        let store = OxigraphStore::in_memory().unwrap();
        let id = add_passkey(&store, "only", &test_passkey(1)).await.unwrap();
        let err = remove_passkey(&store, id).await.unwrap_err();
        assert!(matches!(err, AccountError::LastCredential), "{err}");
        assert_eq!(
            passkeys(&store).await.unwrap().len(),
            1,
            "the passkey remains"
        );
    }

    #[tokio::test]
    async fn the_only_password_cannot_be_removed() {
        let store = OxigraphStore::in_memory().unwrap();
        set_password(&store, "the quick brown fox jumps")
            .await
            .unwrap();
        let err = remove_password(&store).await.unwrap_err();
        assert!(matches!(err, AccountError::LastCredential), "{err}");
        assert!(
            crate::account::has_password(&store).await.unwrap(),
            "the password remains"
        );
    }

    // The guard counts both kinds: a password goes while a passkey stays,
    // and then the passkey is the last credential.
    #[tokio::test]
    async fn the_guard_counts_passwords_and_passkeys_together() {
        let store = OxigraphStore::in_memory().unwrap();
        set_password(&store, "the quick brown fox jumps")
            .await
            .unwrap();
        let id = add_passkey(&store, "only", &test_passkey(1)).await.unwrap();
        remove_password(&store).await.unwrap();
        assert!(!crate::account::has_password(&store).await.unwrap());
        let err = remove_passkey(&store, id).await.unwrap_err();
        assert!(matches!(err, AccountError::LastCredential), "{err}");
    }

    #[tokio::test]
    async fn removing_an_absent_password_is_refused() {
        let store = OxigraphStore::in_memory().unwrap();
        add_passkey(&store, "a", &test_passkey(1)).await.unwrap();
        let err = remove_password(&store).await.unwrap_err();
        assert!(matches!(err, AccountError::NoSuchCredential), "{err}");
    }

    #[tokio::test]
    async fn any_credential_counts_as_one() {
        let store = OxigraphStore::in_memory().unwrap();
        assert!(!has_credential(&store).await.unwrap());
        add_passkey(&store, "a", &test_passkey(1)).await.unwrap();
        assert!(has_credential(&store).await.unwrap());

        let store = OxigraphStore::in_memory().unwrap();
        set_password(&store, "the quick brown fox jumps")
            .await
            .unwrap();
        assert!(has_credential(&store).await.unwrap());
    }

    #[tokio::test]
    async fn an_update_replaces_the_credential_and_keeps_label_and_time() {
        let store = OxigraphStore::in_memory().unwrap();
        let id = add_passkey(&store, "laptop", &test_passkey(1))
            .await
            .unwrap();
        let other = add_passkey(&store, "phone", &test_passkey(2))
            .await
            .unwrap();
        let before = passkeys(&store).await.unwrap();
        let mut counted = json(&test_passkey(1));
        counted["cred"]["counter"] = 7.into();
        let counted: Passkey = serde_json::from_value(counted).unwrap();
        update_passkey(&store, id, &counted).await.unwrap();
        let after = passkeys(&store).await.unwrap();
        assert_eq!(after.len(), 2);
        assert_eq!((after[0].id, after[0].label.as_str()), (id, "laptop"));
        assert_eq!(after[0].created, before[0].created);
        assert_eq!(json(&after[0].passkey)["cred"]["counter"], 7);
        assert_eq!(after[1].id, other);
        assert_eq!(json(&after[1].passkey), json(&before[1].passkey));
    }

    // Two removals that each leave one credential behind cannot both run
    // against the same last-but-one state.
    #[tokio::test]
    async fn concurrent_removals_leave_one_credential() {
        let store = std::sync::Arc::new(OxigraphStore::in_memory().unwrap());
        let a = add_passkey(store.as_ref(), "a", &test_passkey(1))
            .await
            .unwrap();
        let b = add_passkey(store.as_ref(), "b", &test_passkey(2))
            .await
            .unwrap();
        let (ra, rb) = tokio::join!(
            {
                let s = store.clone();
                tokio::spawn(async move { remove_passkey(s.as_ref(), a).await })
            },
            {
                let s = store.clone();
                tokio::spawn(async move { remove_passkey(s.as_ref(), b).await })
            },
        );
        let results = [ra.unwrap(), rb.unwrap()];
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert_eq!(passkeys(store.as_ref()).await.unwrap().len(), 1);
    }
}
