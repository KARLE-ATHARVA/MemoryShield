-- Curated synthetic fixture only. Run against memoryshield_test.
WITH w AS (
 SELECT * FROM memory_workspaces WHERE current_database()='memoryshield_test'
 AND workspace_key='sandbox-phase-f-replay-31648042-0bbd-4e3d-b375-49362daf4726'
), j AS (
 SELECT j.* FROM recovery_jobs j,w WHERE j.id='31857ccb-e011-42a7-b3f1-cd9ab3770531'
 AND j.candidate_generation_id=w.active_generation_id
)
SELECT jsonb_build_object(
 'workspace',w.workspace_key,'revision',w.revision,'active',w.active_generation_id,
 'job',j.id,'incident',j.incident_id,'status',j.status,'baseline',j.plan->>'base_generation_id',
 'claims',(SELECT jsonb_agg(to_jsonb(vv) ORDER BY vv.field_key,vv.version_number) FROM
 (SELECT c.field_key,v.id,v.value,v.version_number,s.filename,s.id source_id,s.trust_status,
 EXISTS(SELECT FROM generation_claim_versions g WHERE g.version_id=v.id AND g.generation_id=w.active_generation_id) active
 FROM claims c JOIN claim_versions v ON c.id=v.claim_id JOIN sources s ON s.id=v.source_id WHERE c.workspace_id=w.id AND s.workspace_id=w.id) vv),
 'generations',(SELECT jsonb_agg(jsonb_build_object('id',id,'state',state)) FROM memory_generations WHERE workspace_id=w.id),
 'edges',(SELECT jsonb_agg(jsonb_build_object('from',parent_id,'to',child_id,'kind',relationship_type,'parent',parent_type,'child',child_type)) FROM dependency_edges WHERE workspace_id=w.id),
 'tasks',(SELECT jsonb_agg(jsonb_build_object('fixture',f.id,'expected',f.expected,'assertions',r.assertions,'question',f.question,'kind',f.kind,'answer',r.answer,'model',r.model_used,'outcome',r.outcome,'versions',r.retrieved_version_ids,'original',e.retrieved_version_ids,'decision',d.output,'event',e.id,'result',r.id)) FROM recovery_replay_fixtures f JOIN recovery_replay_results r ON r.fixture_id=f.id JOIN retrieval_events e ON e.id=f.original_retrieval_id JOIN agent_decisions d ON d.retrieval_event_id=e.id WHERE f.recovery_job_id=j.id AND r.candidate_generation_id=w.active_generation_id),
 'events',(SELECT jsonb_agg(jsonb_build_object('at',created_at,'operation',operation,'role',actor_role,'target',target_id,'id',id) ORDER BY created_at,id) FROM memory_security_audit WHERE workspace_id=w.id),
 'approvals',(SELECT jsonb_agg(jsonb_build_object('id',a.id,'candidate',a.candidate_generation_id,'revision',a.workspace_revision,'fingerprint',a.candidate_fingerprint,'issued',a.issued_at,'decision',a.decision,'key',key_id,'reviewer',reviewer_id,'expires',expires_at,'signature',signature,'revoked',EXISTS(SELECT FROM recovery_approval_v2_revocations WHERE approval_id=a.id))) FROM recovery_approvals_v2 a WHERE recovery_job_id=j.id),
 'runs',(SELECT jsonb_agg(jsonb_build_object('id',id,'decision',decision,'revision',workspace_revision,'candidate',candidate_generation_id,'failures',results->'failure_codes','approvals',results->'approval_ids','verifier',results->>'verifier_role','policy',policy_version,'fingerprint',input_fingerprint)) FROM recovery_verification_runs WHERE recovery_job_id=j.id)
) FROM w,j;
