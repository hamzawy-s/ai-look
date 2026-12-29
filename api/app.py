"""FastAPI application factory for the AI Look Local Web Platform."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .schemas import (
    AddMissionTaskRequest,
    ApplyPresetRequest,
    ApproveTaskRequest,
    CreateMissionRequest,
    GenerateReportRequest,
    IngestHarRequest,
    KnowledgeUpdateRequest,
    MissionTransitionRequest,
    RagSearchRequest,
    RegisterProviderRequest,
    RetestRequest,
    RunAssessmentRequest,
    RunBenchmarkRequest,
    RunMissionRequest,
    ToggleProviderRequest,
    ValidateAuthzSpecRequest,
    ValidateScopeRequest,
)
from .security import SecurityMiddleware, install_error_handlers
from .service import AILookApplicationService, ServiceError

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _raise_http(err: ServiceError) -> None:
    raise HTTPException(status_code=err.status_code, detail={"code": err.code, "message": err.message})


def create_app(
    *,
    db_path: str = "data/lifecycle.db",
    workspace_root: Optional[Path] = None,
    serve_frontend: bool = True,
    allow_test_host: bool = False,
) -> FastAPI:
    root = Path(workspace_root or WORKSPACE_ROOT).resolve()
    service = AILookApplicationService(db_path=db_path, workspace_root=root)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await service.startup()
        try:
            yield
        finally:
            await service.shutdown()

    app = FastAPI(
        title="AI Look Local Platform API",
        version="1.0.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.service = service
    app.add_middleware(SecurityMiddleware, allow_test_host=allow_test_host)
    install_error_handlers(app)

    # ------------------------------------------------------------ System & SSE
    @app.get("/api/v1/health")
    async def health():
        return await service.get_health()

    @app.get("/api/v1/overview")
    async def overview():
        return await service.get_overview()

    @app.get("/api/v1/events/stream")
    async def events_stream():
        return StreamingResponse(
            service.subscribe_events(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # -------------------------------------------------------- Scopes & Assess
    @app.get("/api/v1/scopes/files")
    async def scope_files():
        return {"files": service.list_scope_files()}

    @app.post("/api/v1/scopes/validate")
    async def validate_scope(req: ValidateScopeRequest):
        try:
            return service.validate_scope(req.target_url, req.method, req.scope)
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/assessments")
    async def list_assessments():
        return await service.list_assessments()

    @app.post("/api/v1/assessments/run")
    async def run_assessment(req: RunAssessmentRequest):
        try:
            return await service.run_assessment(req)
        except ServiceError as err:
            _raise_http(err)

    # --------------------------------------------------------------- Missions
    @app.get("/api/v1/missions")
    async def list_missions():
        return {"missions": await service.list_missions()}

    @app.post("/api/v1/missions")
    async def create_mission(req: CreateMissionRequest):
        try:
            return await service.create_mission(req)
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/missions/{mission_id}")
    async def get_mission(mission_id: str):
        try:
            return await service.get_mission_detail(mission_id)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/missions/{mission_id}/run")
    async def run_mission(mission_id: str, req: RunMissionRequest):
        try:
            return await service.run_mission(mission_id, req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/missions/{mission_id}/transition")
    async def transition_mission(mission_id: str, req: MissionTransitionRequest):
        try:
            return await service.transition_mission(mission_id, req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/missions/{mission_id}/tasks")
    async def add_mission_task(mission_id: str, req: AddMissionTaskRequest):
        try:
            return await service.add_mission_task(mission_id, req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/missions/{mission_id}/tasks/{task_id}/approve")
    async def approve_task(mission_id: str, task_id: str, req: ApproveTaskRequest):
        try:
            return await service.approve_mission_task(mission_id, task_id, req.operator_note)
        except ServiceError as err:
            _raise_http(err)

    # ----------------------------------------------- Application Intelligence
    @app.get("/api/v1/app-intelligence/graphs")
    async def list_graphs():
        return {"graphs": await service.list_app_graphs()}

    @app.get("/api/v1/app-intelligence/graphs/{graph_id}")
    async def get_graph(graph_id: str):
        try:
            return await service.get_app_graph(graph_id)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/app-intelligence/ingest-har")
    async def ingest_har(req: IngestHarRequest):
        try:
            return await service.ingest_har(req)
        except ServiceError as err:
            _raise_http(err)

    # ---------------------------------------------------- Findings & Evidence
    @app.get("/api/v1/findings")
    async def list_findings(
        project_id: Optional[str] = Query(default=None),
        include_artifacts: bool = Query(default=True),
    ):
        return await service.list_findings(project_id=project_id, include_artifacts=include_artifacts)

    @app.get("/api/v1/findings/{finding_id}")
    async def get_finding(finding_id: str):
        try:
            return await service.get_finding_detail(finding_id)
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/findings/{finding_id}/enrichment")
    async def finding_enrichment(finding_id: str):
        try:
            return await service.get_finding_enrichment(finding_id)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/findings/retest")
    async def retest_findings(req: RetestRequest):
        try:
            return await service.run_retest(req)
        except ServiceError as err:
            _raise_http(err)

    # -------------------------------------------- Multi-Identity Authorization
    @app.get("/api/v1/authz/overview")
    async def authz_overview():
        return service.get_authz_overview()

    @app.post("/api/v1/authz/specs/validate")
    async def validate_authz_spec(req: ValidateAuthzSpecRequest):
        return service.validate_authz_spec(req.spec)

    # -------------------------------------------------------- AI Orchestration
    @app.get("/api/v1/ai/overview")
    async def ai_overview():
        return await service.get_ai_overview()

    @app.get("/api/v1/ai/control-center")
    async def ai_control_center():
        return service.ai_control_center()

    @app.post("/api/v1/ai/preset")
    async def apply_ai_preset(req: ApplyPresetRequest):
        try:
            return service.apply_ai_preset(req.preset)
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/ai/stack")
    async def ai_stack():
        return service.ai_stack_status()

    @app.get("/api/v1/ai/serving/health")
    async def ai_serving_health(probe: bool = Query(default=False)):
        return service.ai_serving_health(probe=probe)

    @app.get("/api/v1/ai/knowledge/status")
    async def ai_knowledge_status():
        return service.ai_knowledge_status()

    @app.post("/api/v1/ai/knowledge/update")
    async def ai_knowledge_update(req: KnowledgeUpdateRequest):
        try:
            return service.ai_knowledge_update(req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/ai/knowledge/rollback")
    async def ai_knowledge_rollback():
        return service.ai_knowledge_rollback()

    @app.post("/api/v1/ai/rag/search")
    async def ai_rag_search(req: RagSearchRequest):
        try:
            return service.ai_rag_search(req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/ai/providers")
    async def register_provider(req: RegisterProviderRequest):
        try:
            return await service.register_provider(req)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/ai/providers/{model_id}/test")
    async def test_provider(model_id: str):
        try:
            return await service.test_provider(model_id)
        except ServiceError as err:
            _raise_http(err)

    @app.post("/api/v1/ai/providers/{model_id}/toggle")
    async def toggle_provider(model_id: str, req: ToggleProviderRequest):
        try:
            return await service.toggle_provider(model_id, req.enabled, req.set_default)
        except ServiceError as err:
            _raise_http(err)

    # -------------------------------------------------------------- Benchmarks
    @app.get("/api/v1/benchmarks/dataset")
    async def benchmark_dataset():
        return service.get_benchmark_dataset()

    @app.get("/api/v1/benchmarks/ai-explainer")
    async def benchmark_ai_explainer():
        return service.get_ai_explainer_benchmark()

    @app.get("/api/v1/benchmarks/external-comparison")
    async def benchmark_external_comparison():
        return service.get_external_provider_benchmark()

    @app.post("/api/v1/benchmarks/run-reference")
    async def run_benchmark(req: RunBenchmarkRequest):
        return service.run_reference_benchmark(trials=req.trials)

    # ------------------------------------------------------- Reports & History
    @app.get("/api/v1/reports")
    async def list_reports():
        return await service.list_reports()

    @app.post("/api/v1/reports/generate")
    async def generate_report(req: GenerateReportRequest):
        try:
            return await service.generate_project_report(req)
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/reports/export/{project_id}")
    async def export_report(project_id: str, format: str = Query(default="json")):
        try:
            content, media_type, filename = await service.export_project_report(project_id, format)
            return Response(
                content=content,
                media_type=media_type,
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except ServiceError as err:
            _raise_http(err)

    @app.get("/api/v1/audit/events")
    async def audit_events(limit: int = Query(default=100, ge=1, le=500)):
        return {"events": await service.list_audit_events(limit=limit)}

    # ------------------------------------------------- Adapter 1 (Static / SCA)
    @app.get("/api/v1/adapter1/status")
    async def adapter1_status_endpoint():
        return service.get_adapter1_status()

    @app.post("/api/v1/adapter1/analyze-archive")
    async def adapter1_analyze_archive(
        request: Request,
        modes: str = Query(default="sast,sca"),
        include_sarif: bool = Query(default=False),
    ):
        import secrets
        from pathlib import Path as _Path

        # Reject any attempt to supply a local filesystem path via query params
        forbidden_params = {"path", "source_path", "dir", "directory", "file_path", "zip_path"}
        if any(k.lower() in forbidden_params for k in request.query_params.keys()):
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "ARBITRARY_PATH_FORBIDDEN",
                    "message": "Arbitrary filesystem path parameters are not permitted; stream a ZIP archive body instead.",
                },
            )

        content_type = (request.headers.get("content-type") or "").lower()
        if "zip" not in content_type:
            raise HTTPException(
                status_code=415,
                detail={
                    "code": "UNSUPPORTED_MEDIA_TYPE",
                    "message": "Expected raw application/zip request body.",
                },
            )

        parsed_modes = [m.strip().lower() for m in modes.split(",") if m.strip()]
        if not parsed_modes or any(m not in {"sast", "sca"} for m in parsed_modes):
            raise HTTPException(
                status_code=400,
                detail={"code": "INVALID_MODES", "message": "modes must be a comma-separated subset of 'sast,sca'."},
            )

        max_upload_bytes = 10 * 1024 * 1024
        tmp_dir = _Path(service.workspace_root) / ".tmp" / "adapter1-uploads"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_zip = tmp_dir / f"upload-{secrets.token_hex(8)}.zip"
        received = 0
        try:
            with tmp_zip.open("wb") as fh:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    received += len(chunk)
                    if received > max_upload_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail={
                                "code": "UPLOAD_TOO_LARGE",
                                "message": f"Uploaded archive exceeds maximum size of {max_upload_bytes} bytes.",
                            },
                        )
                    fh.write(chunk)
            if received == 0:
                raise HTTPException(
                    status_code=400,
                    detail={"code": "EMPTY_ARCHIVE", "message": "Uploaded archive body is empty."},
                )
            return service.analyze_adapter1_archive(
                tmp_zip, modes=parsed_modes, include_sarif=include_sarif
            )
        except ServiceError as err:
            _raise_http(err)
        finally:
            tmp_zip.unlink(missing_ok=True)

    # ----------------------------------------------- Built SPA static serving
    dist_dir = root / "website" / "dist"
    if serve_frontend and dist_dir.is_dir():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        async def spa_fallback(full_path: str) -> Any:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": "API endpoint not found."})
            target = (dist_dir / full_path).resolve()
            try:
                target.relative_to(dist_dir)
                if full_path and target.is_file():
                    return FileResponse(str(target))
            except ValueError:
                pass
            index_file = dist_dir / "index.html"
            if index_file.is_file():
                return FileResponse(str(index_file))
            raise HTTPException(status_code=404, detail={"code": "SPA_NOT_BUILT", "message": "Frontend build not found."})

    return app
