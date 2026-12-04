use sfos_core::identity::Identity;
use sfos_store::Store;

#[tokio::test]
async fn sessions_follow_logons_leases_and_stops() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let tenant = store
        .ensure_tenant("identity-test", "Identity test")
        .await
        .expect("tenant")
        .id;
    let c = store.pool().get().await.expect("client");
    c.execute(
        "DELETE FROM identity_sessions WHERE tenant_id = $1",
        &[&tenant],
    )
    .await
    .expect("clean");
    let mac = "aa:bb:cc:00:11:99".to_string();
    let apply = |ev: Identity| {
        let store = store.clone();
        async move {
            store
                .apply_identity(tenant, &ev, 3600)
                .await
                .expect("apply")
                .1
        }
    };
    let seen = Identity::Seen {
        ip: "10.9.0.1".into(),
        user: "asha".into(),
        mac: Some(mac.clone()),
        source: "radius",
    };
    assert_eq!(apply(seen).await.as_deref(), Some("asha"));
    // The device moves to a new address: DHCP alone maps it to the same user.
    let lease = Identity::Lease {
        ip: "10.9.0.2".into(),
        mac: mac.clone(),
    };
    assert_eq!(apply(lease).await.as_deref(), Some("asha"));
    // Another device takes the old address.
    let other = Identity::Lease {
        ip: "10.9.0.1".into(),
        mac: "aa:bb:cc:00:11:00".into(),
    };
    assert_eq!(apply(other).await, None);
    let stop = Identity::Ended {
        ip: "10.9.0.2".into(),
        user: "asha".into(),
    };
    assert_eq!(apply(stop).await, None);
}
