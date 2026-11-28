use recon_core::{HttpMethod, RequestSpec, Workspace};
use recon_scan::{scan_repository, sync_scan_to_workspace};
use std::path::Path;
use tempfile::TempDir;

#[test]
fn dogfood_scans_recon_server_axum_routes_and_dtos() {
    let target = Path::new("/home/exedev/Projects/recon/crates/recon-server");
    if !target.is_dir() {
        return;
    }

    let report = scan_repository(target).expect("recon-server scan succeeds");
    assert!(report.files_scanned >= 3);
    assert!(report.frameworks_detected.contains(&"axum".to_string()));

    let has_route = |method: HttpMethod, path: &str| {
        report
            .routes
            .iter()
            .any(|r| r.method == method && r.path == path && r.location.line > 0)
    };

    assert!(has_route(HttpMethod::Get, "/api/v1/workspace"));
    assert!(has_route(HttpMethod::Post, "/api/v1/send"));
    assert!(has_route(HttpMethod::Post, "/api/v1/twin"));
    assert!(has_route(HttpMethod::Get, "/api/v1/volatile-ignores"));
    assert!(has_route(HttpMethod::Post, "/api/v1/volatile-ignores"));
    assert!(has_route(HttpMethod::Get, "/ws"));

    let send_route = report
        .routes
        .iter()
        .find(|r| r.method == HttpMethod::Post && r.path == "/api/v1/send")
        .expect("finds /api/v1/send");
    assert_eq!(send_route.location.file, "src/lib.rs");
    assert!(send_route.location.line > 150);
    assert!(
        send_route
            .handler_name
            .as_deref()
            .is_some_and(|h| h.contains("send_request"))
    );
}

#[test]
fn dogfood_scans_arvo_starter_api_and_mo_structs() {
    let target = Path::new("/home/exedev/Projects/arvo/examples/arvo-starter");
    if !target.is_dir() {
        return;
    }

    let report = scan_repository(target).expect("arvo-starter scan succeeds");
    assert!(report.frameworks_detected.contains(&"arvo".to_string()));

    let has_route = |method: HttpMethod, path: &str| {
        report
            .routes
            .iter()
            .any(|r| r.method == method && r.path == path && r.location.line > 0)
    };

    assert!(has_route(HttpMethod::Get, "/login"));
    assert!(has_route(HttpMethod::Post, "/login"));
    assert!(has_route(HttpMethod::Post, "/logout"));
    assert!(has_route(HttpMethod::Get, "/"));
    assert!(has_route(HttpMethod::Post, "/bills"));
    assert!(has_route(HttpMethod::Post, "/bills/{id}/pay"));
    assert!(has_route(HttpMethod::Post, "/imports/csv"));

    let pay_route = report
        .routes
        .iter()
        .find(|r| r.path == "/bills/{id}/pay" && r.method == HttpMethod::Post)
        .expect("finds /bills/{id}/pay");
    assert_eq!(
        pay_route.auth_hint.as_deref(),
        Some("Routes.Member via Routes.authenticate")
    );
    assert_eq!(pay_route.request_dto.as_deref(), Some("PayInput"));

    for dto_name in ["Bill", "PayInput", "HomeProps"] {
        assert!(
            report.dtos.iter().any(|d| d.name == dto_name),
            "expected Mo struct DTO `{dto_name}`"
        );
    }
    let pay_dto = report.dtos.iter().find(|d| d.name == "PayInput").unwrap();
    let reason_field = pay_dto.fields.iter().find(|f| f.name == "reason").unwrap();
    assert!(!reason_field.required);
}

#[test]
fn scans_all_synthetics_ts_py_go_elixir_ruby_and_specs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // 1. TypeScript: Next.js App Router + Hono + TS interface + Zod
    std::fs::create_dir_all(root.join("src/app/api/students/[id]")).unwrap();
    std::fs::write(
        root.join("src/app/api/students/[id]/route.ts"),
        r#"
export interface StudentDetail {
  id: string;
  email?: string;
}

export async function GET(req: Request) {
  return Response.json({ id: "1" });
}
export async function DELETE(req: Request) {
  return Response.json({ deleted: true });
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("src/hono_api.ts"),
        r#"
import { Hono } from 'hono';
import { z } from 'zod';

const CreateBillSchema = z.object({
  title: z.string(),
  amount_cents: z.number().int(),
  note: z.string().optional(),
});

const app = new Hono().basePath('/api/v2');
app.get('/health', healthCheck);
app.post('/bills', createBill);
"#,
    )
    .unwrap();

    // 2. Python: FastAPI + Pydantic + Django
    std::fs::create_dir_all(root.join("py_app")).unwrap();
    std::fs::write(
        root.join("py_app/main.py"),
        r#"
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional

class EnrollmentIn(BaseModel):
    student_id: str
    credits: int
    advisor_note: Optional[str] = None

class EnrollmentOut(BaseModel):
    id: str
    status: str

router = APIRouter()

@router.post("/enrollments", response_model=EnrollmentOut)
async def create_enrollment(payload: EnrollmentIn, user=Depends(get_user)):
    return {"id": "e1", "status": "ok"}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("py_app/urls.py"),
        r#"
from django.urls import path
urlpatterns = [
    path("students/<int:id>/", student_detail),
]
"#,
    )
    .unwrap();

    // 3. Go: Chi + struct tags
    std::fs::create_dir_all(root.join("go_svc")).unwrap();
    std::fs::write(
        root.join("go_svc/routes.go"),
        r#"
package main
import "github.com/go-chi/chi/v5"

type LedgerEntry struct {
    EntryID string `json:"entry_id"`
    AmountCents int64 `json:"amount_cents"`
    Memo *string `json:"memo,omitempty"`
}

func Register(r chi.Router) {
    r.Route("/ledger", func(r chi.Router) {
        r.Get("/{entry_id}", GetEntry)
        r.Post("/", CreateEntry)
    })
}
"#,
    )
    .unwrap();

    // 4. Elixir / Phoenix router.ex + Ecto schema
    std::fs::create_dir_all(root.join("lib/my_app_web")).unwrap();
    std::fs::write(
        root.join("lib/my_app_web/router.ex"),
        r#"
defmodule MyAppWeb.Router do
  use MyAppWeb, :router

  scope "/api/phoenix", MyAppWeb do
    pipe_through :api
    get "/status", HealthController, :index
    resources "/courses", CourseController, only: [:index, :show, :create]
  end

  live "/admin/dashboard", DashboardLive, :home
end
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("lib/my_app_web/student.ex"),
        r#"
defmodule MyApp.Student do
  use Ecto.Schema
  schema "students" do
    field :full_name, :string
    field :gpa, :float
  end
end
"#,
    )
    .unwrap();

    // 5. Ruby / Rails config/routes.rb
    std::fs::create_dir_all(root.join("config")).unwrap();
    std::fs::write(
        root.join("config/routes.rb"),
        r#"
Rails.application.routes.draw do
  namespace :rails_api do
    get "/ping", to: "health#ping"
    resources :invoices, only: [:index, :create, :destroy]
  end
end
"#,
    )
    .unwrap();

    // 6. OpenAPI + GraphQL + Protobuf specs
    std::fs::create_dir_all(root.join("specs")).unwrap();
    std::fs::write(
        root.join("specs/openapi.yaml"),
        r#"
openapi: "3.1.0"
info:
  title: Sample
  version: "1.0.0"
paths:
  /v1/catalog/{item_id}:
    get:
      operationId: getCatalogItem
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("specs/schema.graphql"),
        r#"
type StudentGql {
  id: ID!
  email: String!
}
type Query {
  student(id: ID!): StudentGql!
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("specs/service.proto"),
        r#"
syntax = "proto3";
package billing.v1;
message ChargeRequest {
  string account_id = 1;
  int64 cents = 2;
}
message ChargeResponse {
  string status = 1;
}
service BillingService {
  rpc Charge (ChargeRequest) returns (ChargeResponse);
}
"#,
    )
    .unwrap();

    let report = scan_repository(root).expect("synthetic scan passes");

    let has = |m: HttpMethod, p: &str, fw: &str| {
        report
            .routes
            .iter()
            .any(|r| r.method == m && r.path == p && r.framework == fw)
    };

    assert!(has(HttpMethod::Get, "/api/students/{id}", "nextjs"));
    assert!(has(HttpMethod::Delete, "/api/students/{id}", "nextjs"));
    assert!(has(HttpMethod::Get, "/api/v2/health", "hono"));
    assert!(has(HttpMethod::Post, "/api/v2/bills", "hono"));
    assert!(has(HttpMethod::Post, "/enrollments", "fastapi"));
    assert!(has(HttpMethod::Get, "/students/{id}", "django"));
    assert!(has(HttpMethod::Get, "/ledger/{entry_id}", "chi"));
    assert!(has(HttpMethod::Post, "/ledger", "chi"));
    assert!(has(HttpMethod::Get, "/api/phoenix/status", "phoenix"));
    assert!(has(HttpMethod::Get, "/api/phoenix/courses", "phoenix"));
    assert!(has(HttpMethod::Get, "/api/phoenix/courses/{id}", "phoenix"));
    assert!(has(HttpMethod::Post, "/api/phoenix/courses", "phoenix"));
    assert!(has(HttpMethod::Get, "/admin/dashboard", "phoenix"));
    assert!(has(HttpMethod::Get, "/rails_api/ping", "rails"));
    assert!(has(HttpMethod::Get, "/rails_api/invoices", "rails"));
    assert!(has(HttpMethod::Post, "/rails_api/invoices", "rails"));
    assert!(has(HttpMethod::Delete, "/rails_api/invoices/{id}", "rails"));
    assert!(has(HttpMethod::Get, "/v1/catalog/{item_id}", "openapi"));
    assert!(has(HttpMethod::Post, "/graphql/student", "graphql"));
    assert!(has(
        HttpMethod::Post,
        "/billing.v1.BillingService/Charge",
        "protobuf"
    ));

    for dto in [
        "StudentDetail",
        "CreateBillSchema",
        "EnrollmentIn",
        "LedgerEntry",
        "Student",
        "StudentGql",
        "ChargeRequest",
    ] {
        assert!(
            report.dtos.iter().any(|d| d.name == dto),
            "missing DTO `{dto}`"
        );
    }

    // Verify FastAPI DTO linkage
    let fastapi_r = report
        .routes
        .iter()
        .find(|r| r.framework == "fastapi")
        .unwrap();
    assert_eq!(fastapi_r.request_dto.as_deref(), Some("EnrollmentIn"));
    assert_eq!(fastapi_r.response_dto.as_deref(), Some("EnrollmentOut"));
}

#[test]
fn sync_stamps_handler_location_and_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("collections")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();

    std::fs::write(
        root.join("src/routes.rs"),
        r#"
use axum::{Router, routing::get};
pub fn router() -> Router {
    Router::new()
        .route("/v1/students", get(list_students))
        .route("/v1/courses", get(list_courses))
}
"#,
    )
    .unwrap();

    let existing = RequestSpec {
        id: "list-students".to_string(),
        name: "List Students".to_string(),
        folder: Some("SIS".to_string()),
        source_file: Some("collections/sis.http".to_string()),
        method: HttpMethod::Get,
        url: "{{base_url}}/v1/students".to_string(),
        ..RequestSpec::default()
    };
    std::fs::write(
        root.join("collections/sis.http"),
        recon_core::http_file::serialize_http_file(&[existing]),
    )
    .unwrap();

    let report = scan_repository(root).unwrap();
    let ws1 = Workspace::load(root).unwrap();
    let sum1 = sync_scan_to_workspace(&ws1, &report, true).unwrap();
    assert_eq!(sum1.updated_existing, 1);
    assert_eq!(sum1.added_new, 1);
    assert_eq!(
        sum1.generated_file.as_deref(),
        Some("collections/discovered.http")
    );

    let ws2 = Workspace::load(root).unwrap();
    let sis_req = ws2.find_request("List Students").unwrap();
    assert!(
        sis_req
            .handler_location
            .as_deref()
            .is_some_and(|h| h.starts_with("src/routes.rs:"))
    );

    // Second sync must be idempotent (0 updates, 0 new additions)
    let sum2 = sync_scan_to_workspace(&ws2, &report, true).unwrap();
    assert_eq!(sum2.updated_existing, 0);
    assert_eq!(sum2.added_new, 0);
}
