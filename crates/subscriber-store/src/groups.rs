//! Groups of UEs (TS 23.501 §5.9.7): the external group ID that AFs know a
//! group by (`extgroupid-…`), and the internal one in the subscription data
//! of its members.
//!
//! Who is in a group is kept once: in each member's access and mobility
//! subscription data (`internalGroupIds`), which the AMF gets, and the same
//! in its session management data, which the SMF gets. The group itself is
//! its pair of IDs, and the AFs that may have them translated.

use std::collections::BTreeSet;

use corus_sbi::SbiError;
use serde_json::{Value, json};

use crate::resource::{AM_DATA, GROUP_IDENTIFIERS, SM_DATA};
use crate::{Key, SubscriberStore};

/// Create a group, or replace the IDs of the AFs that may have its IDs
/// translated (any, if there are none). Returns whether it was created. The
/// internal group ID of a group with members stays.
pub async fn set(store: &SubscriberStore, ext: &str, int: &str, allowed_afs: &[String]) -> anyhow::Result<bool> {
    let mut doc = json!({ "extGroupId": ext, "intGroupId": int });
    if !allowed_afs.is_empty() {
        doc["allowedAfIds"] = json!(allowed_afs);
    }
    if let Some(Err(e)) = crate::resource::check(GROUP_IDENTIFIERS, &doc) {
        anyhow::bail!("group identifiers: {e}");
    }
    if let Some(other) = with_internal_id(store, int).await?
        && other["extGroupId"] != ext
    {
        anyhow::bail!("{int} is the internal ID of {}", other["extGroupId"]);
    }
    if let Some(old) = with_external_id(store, ext).await?
        && old["intGroupId"] != int
    {
        let old = old["intGroupId"].as_str().unwrap_or_default();
        anyhow::ensure!(
            store.group_members(old).await?.is_empty(),
            "{ext} has members with the internal ID {old}: remove them first"
        );
    }
    Ok(store.put(&Key::group(ext), doc).await?)
}

/// The IDs of the group with this external ID.
pub async fn with_external_id(store: &SubscriberStore, ext: &str) -> Result<Option<Value>, SbiError> {
    store.get(&Key::group(ext)).await
}

/// The IDs of the group with this internal ID.
pub async fn with_internal_id(store: &SubscriberStore, int: &str) -> Result<Option<Value>, SbiError> {
    let all = all(store).await?;
    Ok(all.into_iter().find(|g| {
        g["intGroupId"]
            .as_str()
            .is_some_and(|other| other.eq_ignore_ascii_case(int))
    }))
}

/// The IDs of every group, in the order of the external ones.
pub async fn all(store: &SubscriberStore) -> Result<Vec<Value>, SbiError> {
    let all = store.all(GROUP_IDENTIFIERS).await?;
    Ok(all.into_iter().map(|(_, doc)| doc).collect())
}

/// Put the UE in the group, or take it out. Returns whether that changed
/// anything.
pub async fn set_member(store: &SubscriberStore, ext: &str, supi: &str, member: bool) -> anyhow::Result<bool> {
    let Some(group) = with_external_id(store, ext).await? else {
        anyhow::bail!("no group {ext}");
    };
    let int = group["intGroupId"].as_str().unwrap_or_default();
    anyhow::ensure!(
        store.get(&Key::new(supi, AM_DATA)).await?.is_some(),
        "{supi} has no access and mobility subscription data"
    );
    change(store, int, supi, member).await
}

/// Remove the group, and its members from it. Returns whether there was one.
pub async fn delete(store: &SubscriberStore, ext: &str) -> anyhow::Result<bool> {
    let Some(group) = with_external_id(store, ext).await? else {
        return Ok(false);
    };
    let int = group["intGroupId"].as_str().unwrap_or_default();
    for (supi, _) in store.group_members(int).await? {
        change(store, int, &supi, false).await?;
    }
    Ok(store.delete(&Key::group(ext)).await?)
}

async fn change(store: &SubscriberStore, int: &str, supi: &str, member: bool) -> anyhow::Result<bool> {
    let mut changed = false;
    for resource in [AM_DATA, SM_DATA] {
        let key = Key::new(supi, resource);
        let Some(doc) = store.get(&key).await? else {
            continue;
        };
        let mut groups = groups_of(&doc);
        let there = match member {
            true => !groups.insert(int.to_string()),
            false => !groups.remove(int),
        };
        if there {
            continue;
        }
        changed = true;
        store
            .update(&key, |mut doc| {
                let mut groups = groups_of(&doc);
                match member {
                    true => groups.insert(int.to_string()),
                    false => groups.remove(int),
                };
                set_groups_in(&mut doc, &groups);
                Ok(doc)
            })
            .await?;
    }
    Ok(changed)
}

/// The internal group IDs in a data set: of any entry of session management
/// data.
pub(crate) fn groups_of(doc: &Value) -> BTreeSet<String> {
    let objects = match doc {
        Value::Array(entries) => entries.iter().collect(),
        one => vec![one],
    };
    objects
        .into_iter()
        .flat_map(|o| o["internalGroupIds"].as_array().into_iter().flatten())
        .filter_map(|g| g.as_str().map(str::to_string))
        .collect()
}

/// Put the internal group IDs in a data set: in each entry of session
/// management data.
pub(crate) fn set_groups_in(doc: &mut Value, groups: &BTreeSet<String>) {
    let objects = match doc {
        Value::Array(entries) => entries.iter_mut().collect(),
        one => vec![one],
    };
    for object in objects.into_iter().filter_map(Value::as_object_mut) {
        match groups.is_empty() {
            true => object.remove("internalGroupIds"),
            false => object.insert("internalGroupIds".into(), json!(groups)),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::{Profile, set_profile};

    async fn members(store: &SubscriberStore) {
        let n = u128::from(std::process::id());
        let ue = |i: u128| format!("imsi-00103{:010}", (n + i) % 10_000_000_000);
        let (ext, int) = (
            format!("extgroupid-{n}@corus.example"),
            format!("{:08x}-001-01-0a", n as u32),
        );
        let msisdn = format!("1555{:010}", n % 10_000_000_000);
        let profile = Profile {
            msisdn: Some(msisdn.clone()),
            ..Default::default()
        };
        set_profile(store, &ue(1), &profile).await.unwrap();
        set_profile(store, &ue(2), &Profile::default()).await.unwrap();

        assert!(set_member(store, &ext, &ue(1), true).await.is_err());
        assert!(set(store, &ext, "not an ID", &[]).await.is_err());
        assert!(set(store, &ext, &int, &[]).await.unwrap());
        assert!(!set(store, &ext, &int, &["af1".into()]).await.unwrap());
        assert!(set(store, "extgroupid-other@corus.example", &int, &[]).await.is_err());
        let group = with_internal_id(store, &int).await.unwrap().unwrap();
        assert_eq!(group["extGroupId"], ext.as_str());
        assert_eq!(group["allowedAfIds"], json!(["af1"]));

        assert!(set_member(store, &ext, &ue(1), true).await.unwrap());
        assert!(!set_member(store, &ext, &ue(1), true).await.unwrap());
        assert!(set_member(store, &ext, &ue(2), true).await.unwrap());
        assert!(set_member(store, &ext, "imsi-1", true).await.is_err());
        let mut expected = vec![(ue(1), vec![format!("msisdn-{msisdn}")]), (ue(2), vec![])];
        expected.sort();
        assert_eq!(store.group_members(&int).await.unwrap(), expected);
        assert!(
            set(store, &ext, "0000000b-001-01-0b", &[]).await.is_err(),
            "has members"
        );
        // Another profile leaves the UE in the group.
        set_profile(store, &ue(1), &profile).await.unwrap();
        let sm = store.get(&Key::new(ue(1), SM_DATA)).await.unwrap().unwrap();
        assert_eq!(sm[0]["internalGroupIds"], json!([int]));
        assert!(set_member(store, &ext, &ue(2), false).await.unwrap());
        assert_eq!(store.group_members(&int).await.unwrap().len(), 1);
        // A group is no UE.
        let page = store.ue_ids("", None, 1000).await.unwrap();
        assert!(!page.iter().any(|id| id == GROUP_IDENTIFIERS));

        assert!(delete(store, &ext).await.unwrap());
        assert!(!delete(store, &ext).await.unwrap());
        assert!(store.group_members(&int).await.unwrap().is_empty());
        let am = store.get(&Key::new(ue(1), AM_DATA)).await.unwrap().unwrap();
        assert!(am.get("internalGroupIds").is_none());
        for i in [1, 2] {
            store.delete_all(&ue(i)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn members_of_groups() {
        members(&SubscriberStore::memory()).await;
        match std::env::var("CORUS_TEST_DATABASE_URL") {
            Ok(url) => members(&SubscriberStore::postgres(&url, 2).await.unwrap()).await,
            Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
        }
    }
}
