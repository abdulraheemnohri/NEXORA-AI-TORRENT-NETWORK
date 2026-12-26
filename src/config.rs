use serde::{Serialize,Deserialize};use std::{fs,path::Path};
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Config{pub node:Node,pub storage:Storage,pub network:Network,pub agent:Agent,pub security:Security}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Node{pub name:String,pub data_dir:String,pub max_connections:u32}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Storage{pub directory:String,pub max_bytes:u64,pub piece_size:u32,pub verify_on_import:bool}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Network{pub enabled:bool,pub bootstrap_peers:Vec<String>,pub dht:bool,pub relay:bool}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Agent{pub autonomy:String,pub sandbox_required:bool,pub approval_install:bool,pub approval_network:bool,pub approval_filesystem_write:bool,pub approval_process_execution:bool,pub max_task_seconds:u64,pub max_memory_mb:u64}
#[derive(Debug,Clone,Serialize,Deserialize)]#[serde(default)]pub struct Security{pub identity_file:String,pub allow_unsigned_manifests:bool}
impl Default for Config{fn default()->Self{Self{node:Node::default(),storage:Storage::default(),network:Network::default(),agent:Agent::default(),security:Security::default()}}}
impl Default for Node{fn default()->Self{Self{name:"nexora-node".into(),data_dir:"./data".into(),max_connections:64}}}
impl Default for Storage{fn default()->Self{Self{directory:"./data/store".into(),max_bytes:10737418240,piece_size:1048576,verify_on_import:true}}}
impl Default for Network{fn default()->Self{Self{enabled:false,bootstrap_peers:vec![],dht:false,relay:false}}}
impl Default for Agent{fn default()->Self{Self{autonomy:"autonomous-approval".into(),sandbox_required:true,approval_install:true,approval_network:true,approval_filesystem_write:true,approval_process_execution:true,max_task_seconds:900,max_memory_mb:512}}}
impl Default for Security{fn default()->Self{Self{identity_file:"./identity/node.key".into(),allow_unsigned_manifests:false}}}
impl Config{pub fn load(p:&Path)->anyhow::Result<Self>{if !p.exists(){return Ok(Self::default())}Ok(toml::from_str(&fs::read_to_string(p)?)?)}pub fn save(&self,p:&Path)->anyhow::Result<()>{if let Some(d)=p.parent(){fs::create_dir_all(d)?}fs::write(p,toml::to_string_pretty(self)?)?;Ok(())}pub fn validate(&self)->anyhow::Result<()>{if self.node.max_connections==0{anyhow::bail!("max_connections must be positive")}if !(16384..=16777216).contains(&self.storage.piece_size){anyhow::bail!("piece_size must be 16 KiB..16 MiB")}if !self.agent.sandbox_required{anyhow::bail!("sandbox_required cannot be disabled")}if self.agent.autonomy!="autonomous-approval"{anyhow::bail!("Only autonomous-approval mode is supported")}Ok(())}}
