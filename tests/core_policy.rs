use nexora::{agent::TaskManifest,config::Config,AGENT_TORRENT_PROTOCOL};

#[test]
fn default_config_is_safe_and_valid(){
    let config=Config::default();
    assert!(config.validate().is_ok());
    assert!(!config.network.enabled);
    assert!(config.agent.sandbox_required);
}

#[test]
fn rejects_disabling_sandbox(){
    let mut config=Config::default();
    config.agent.sandbox_required=false;
    assert!(config.validate().is_err());
}

#[test]
fn rejects_unapproved_network_task(){
    let task=TaskManifest{
        protocol:AGENT_TORRENT_PROTOCOL.into(),
        task_id:"test-1".into(),
        task_type:"analysis".into(),
        description:"test".into(),
        required_capabilities:vec![],
        autonomy:"autonomous-approval".into(),
        sandbox_required:true,
        network_access:true,
        max_runtime_seconds:30,
        approval_required:false,
    };
    assert!(task.validate().is_err());
}
