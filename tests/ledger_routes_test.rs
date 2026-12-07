use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use actix_web::{test, web, App};
use rust_bc::{
    api::routes::ApiRoutes,
    mining::MiningService,
    storage::{BlockStore, MemoryStore},
    AppState,
};

static PROCESS_ENV: Mutex<()> = Mutex::new(());

struct Ledger {
    store: Arc<dyn BlockStore>,
    state: AppState,
    _env_guard: MutexGuard<'static, ()>,
}

fn ledger(acl_mode: Option<&str>) -> Ledger {
    let env_guard = PROCESS_ENV.lock().unwrap_or_else(|e| e.into_inner());
    match acl_mode {
        Some(mode) => std::env::set_var("ACL_MODE", mode),
        None => std::env::remove_var("ACL_MODE"),
    }
    let store: Arc<dyn BlockStore> = Arc::new(MemoryStore::new());
    let mut state = AppState::test_default();
    let stores = std::collections::HashMap::from([("default".to_string(), store.clone())]);
    state.store = Arc::new(RwLock::new(stores));
    state.mining_service = Some(Arc::new(MiningService::new(store.clone())));
    Ledger {
        store,
        state,
        _env_guard: env_guard,
    }
}

async fn call(state: AppState, request: test::TestRequest) -> u16 {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(state))
            .configure(ApiRoutes::configure),
    )
    .await;
    test::call_service(&app, request.to_request())
        .await
        .status()
        .as_u16()
}

#[actix_web::test]
async fn mining_pays_no_one() {
    let ledger = ledger(Some("permissive"));
    let request = test::TestRequest::post()
        .uri("/api/v1/mine")
        .set_json(serde_json::json!({ "miner_address": "attacker" }));

    assert_eq!(call(ledger.state, request).await, 201);
    assert_eq!(ledger.store.calculate_balance("attacker").unwrap(), 0);
    assert_eq!(ledger.store.calculate_balance("block-rewards").unwrap(), 0);
}

#[actix_web::test]
async fn operator_endpoints_refuse_without_permissive_acl() {
    let ledger = ledger(None);
    let mine = test::TestRequest::post()
        .uri("/api/v1/mine")
        .set_json(serde_json::json!({}));
    let blocks = test::TestRequest::post()
        .uri("/api/v1/blocks")
        .set_json(serde_json::json!({ "transactions": [] }));

    assert_eq!(call(ledger.state.clone(), mine).await, 403);
    assert_eq!(call(ledger.state, blocks).await, 403);
}

#[actix_web::test]
async fn token_and_value_routes_are_switched_off() {
    let ledger = ledger(Some("permissive"));
    let account = "did:goya:".to_string() + &"ab".repeat(64);
    let gets = [
        "/api/v1/tokenomics/supply".to_string(),
        "/api/v1/tokenomics/fee".to_string(),
        "/api/v1/tokenomics/inflation".to_string(),
        "/api/v1/staking/validators".to_string(),
        format!("/api/v1/staking/validator/{account}"),
        format!("/api/v1/staking/my-stake/{account}"),
        format!("/api/v1/savings/{account}"),
        format!("/api/v1/accounts/{account}"),
        format!("/api/v1/wallets/{account}"),
        format!("/api/v1/wallets/{account}/transactions"),
        "/api/v1/bridge/transfer/any".to_string(),
        "/api/v1/bridge/chains".to_string(),
        format!("/api/v1/bridge/balances/{account}"),
        "/api/v1/contracts".to_string(),
        "/api/v1/contracts/c1".to_string(),
        "/api/v1/contracts/c1/totalSupply".to_string(),
        format!("/api/v1/contracts/c1/balance/{account}"),
        "/api/v1/contracts/c1/nft/totalSupply".to_string(),
        "/api/v1/contracts/c1/nft/1/owner".to_string(),
        "/api/v1/airdrop/tiers".to_string(),
        "/api/v1/airdrop/statistics".to_string(),
    ];
    let posts = [
        "/api/v1/transactions",
        "/api/v1/savings/lock",
        "/api/v1/savings/release",
        "/api/v1/wallets/create",
        "/api/v1/bridge/transfer",
        "/api/v1/bridge/inbound",
        "/api/v1/contracts",
        "/api/v1/contracts/c1/execute",
        "/api/v1/contracts/c1/nft/1/metadata",
    ];

    for uri in gets {
        let status = call(ledger.state.clone(), test::TestRequest::get().uri(&uri)).await;
        assert_eq!(status, 404, "GET {uri}");
    }
    for uri in posts {
        let request = test::TestRequest::post()
            .uri(uri)
            .set_json(serde_json::json!({}));
        assert_eq!(call(ledger.state.clone(), request).await, 404, "POST {uri}");
    }
}
