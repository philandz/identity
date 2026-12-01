//! Workspace modules & user preferences (plan 2026-12-01 M1, ADR-0002, ADR-0005).
//! Needs MySQL, like `identity_service_test.rs`:
//! `DATABASE_URL=... JWT_SECRET=... SUPER_ADMIN_EMAIL=... SUPER_ADMIN_PASSWORD=... cargo test --test workspace_test`

use identity::handler::IdentityHandler;
use identity::manager::biz::IdentityBiz;
use identity::manager::repository::IdentityRepository;
use identity::pb::service::identity::identity_service_client::IdentityServiceClient;
use identity::pb::service::identity::identity_service_server::IdentityServiceServer;
use identity::pb::service::identity::{
    GetUserPreferencesRequest, IsModuleEnabledRequest, ListOrgModulesRequest, LoginRequest,
    RegisterRequest, SetOrgModuleRequest, UserPreferences,
};
use sqlx::MySqlPool;
use std::sync::Arc;
use tonic::{transport::Channel, Code, Request};

type Client = IdentityServiceClient<Channel>;

fn with_bearer<T>(message: T, token: &str) -> Request<T> {
    let mut req = Request::new(message);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

async fn setup() -> Client {
    dotenvy::dotenv().ok();
    std::env::set_var(
        "JWT_SECRET",
        std::env::var("JWT_SECRET").unwrap_or_else(|_| "test-secret".to_string()),
    );
    std::env::set_var("NOTIFY_ENABLED", "false");
    let url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for integration tests");
    let pool = MySqlPool::connect(&url).await.unwrap();
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator.run(&pool).await.unwrap();

    let config = philand_configs::IdentityServiceConfig::from_env().expect("identity config");
    let repo = IdentityRepository::from_pool(Arc::new(pool));
    let biz = Arc::new(IdentityBiz::new(
        repo,
        config,
        None,
        Arc::new(philand_notify::NoopMailer::new()),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(IdentityServiceServer::new(IdentityHandler::new(biz)))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    IdentityServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

/// Registers a fresh user and returns (access token, id of their own organization).
async fn user(client: &mut Client) -> (String, String) {
    let email = format!("ws-{}@example.com", uuid::Uuid::new_v4());
    client
        .register(Request::new(RegisterRequest {
            email: email.clone(),
            password: "password123".into(),
            display_name: "Workspace".into(),
        }))
        .await
        .unwrap();
    let login = client
        .login(Request::new(LoginRequest {
            email,
            password: "password123".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    let org = login
        .organizations
        .first()
        .and_then(|o| o.base.as_ref())
        .expect("personal org")
        .id
        .clone();
    (login.access_token, org)
}

#[tokio::test]
#[serial_test::serial]
async fn modules_default_to_finance_only_and_owner_can_turn_them_on() {
    let mut c = setup().await;
    let (token, org) = user(&mut c).await;

    let list = |c: &mut Client| {
        let req = with_bearer(
            ListOrgModulesRequest {
                org_id: org.clone(),
            },
            &token,
        );
        let mut c = c.clone();
        async move { c.list_org_modules(req).await.unwrap().into_inner().modules }
    };
    let before = list(&mut c).await;
    assert_eq!(
        before.first().map(|m| m.module_key.as_str()),
        Some("finance")
    );
    assert!(before
        .iter()
        .all(|m| m.enabled == (m.module_key == "finance")));

    let set = c
        .set_org_module(with_bearer(
            SetOrgModuleRequest {
                org_id: org.clone(),
                module_key: "planner".into(),
                enabled: true,
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(set.enabled);
    let after = list(&mut c).await;
    assert!(after.iter().any(|m| m.module_key == "planner" && m.enabled));

    let internal = c
        .is_module_enabled(Request::new(IsModuleEnabledRequest {
            org_id: org.clone(),
            module_key: "planner".into(),
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(internal.enabled);

    // finance cannot be turned off; unknown modules are rejected
    let err = c
        .set_org_module(with_bearer(
            SetOrgModuleRequest {
                org_id: org.clone(),
                module_key: "finance".into(),
                enabled: false,
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    let err = c
        .set_org_module(with_bearer(
            SetOrgModuleRequest {
                org_id: org.clone(),
                module_key: "games".into(),
                enabled: true,
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
#[serial_test::serial]
async fn outsiders_cannot_read_or_change_modules() {
    let mut c = setup().await;
    let (_owner, org) = user(&mut c).await;
    let (stranger, _) = user(&mut c).await;
    let err = c
        .list_org_modules(with_bearer(
            ListOrgModulesRequest {
                org_id: org.clone(),
            },
            &stranger,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    let err = c
        .set_org_module(with_bearer(
            SetOrgModuleRequest {
                org_id: org,
                module_key: "planner".into(),
                enabled: true,
            },
            &stranger,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[tokio::test]
#[serial_test::serial]
async fn preferences_default_then_round_trip() {
    let mut c = setup().await;
    let (token, _) = user(&mut c).await;
    let p = c
        .get_user_preferences(with_bearer(GetUserPreferencesRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (p.theme.as_str(), p.color_mode.as_str(), p.updated_at),
        ("light", "system", 0)
    );

    let saved = c
        .update_user_preferences(with_bearer(
            UserPreferences {
                theme: "neon-lime".into(),
                color_mode: "dark".into(),
                module_colors: false,
                font_scale: "lg".into(),
                hidden_modules: vec!["tools".into(), "finance".into()],
                updated_at: 0,
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(saved.hidden_modules, vec!["tools".to_string()]);
    let again = c
        .get_user_preferences(with_bearer(GetUserPreferencesRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.theme, "neon-lime");
    assert!(!again.module_colors);
    assert_eq!(again.hidden_modules, vec!["tools".to_string()]);
    assert!(again.updated_at > 0);

    let err = c
        .update_user_preferences(with_bearer(
            UserPreferences {
                theme: "pink".into(),
                ..again
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}
