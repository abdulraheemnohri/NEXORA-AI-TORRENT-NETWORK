use clap::{Parser,Subcommand};use std::path::PathBuf;use nexora::{config::Config,identity,manifest,store};
#[derive(Parser)]#[command(name="nexora",version,about="NEXORA decentralized AI and agent network")]struct Cli{#[arg(long,global=true,default_value="nexora.toml")]config:PathBuf,#[command(subcommand)]cmd:Command}
#[derive(Subcommand)]enum Command{Init{#[arg(long)]force:bool},Config{#[command(subcommand)]cmd:ConfigCmd},Identity{#[command(subcommand)]cmd:IdentityCmd},Store{#[command(subcommand)]cmd:StoreCmd},Manifest{#[command(subcommand)]cmd:ManifestCmd},Node{#[command(subcommand)]cmd:NodeCmd},Version}
#[derive(Subcommand)]enum ConfigCmd{Show,Validate,Generate}
#[derive(Subcommand)]enum IdentityCmd{Create,Show}
#[derive(Subcommand)]enum StoreCmd{Add{file:PathBuf},Verify{file:PathBuf,hash:String}}
#[derive(Subcommand)]enum ManifestCmd{Create{file:PathBuf,#[arg(long)]name:String,#[arg(long,default_value="1.0.0")]version:String,#[arg(long)]format:String,#[arg(long,default_value="SEE_LICENSE")]license:String,#[arg(long,default_value="artifact.manifest.json")]output:PathBuf},Verify{manifest:PathBuf,file:PathBuf}}
#[derive(Subcommand)]enum NodeCmd{Status}
fn main()->anyhow::Result<()>{tracing_subscriber::fmt().with_env_filter("info").init();let a=Cli::parse();match a.cmd{
Command::Init{force}=>{if a.config.exists()&&!force{anyhow::bail!("Config exists; pass --force to replace")}Config::default().save(&a.config)?;println!("Created {}",a.config.display())},
Command::Config{cmd}=>match cmd{ConfigCmd::Show=>println!("{}",toml::to_string_pretty(&Config::load(&a.config)?)?),ConfigCmd::Validate=>{Config::load(&a.config)?.validate()?;println!("Configuration valid")},ConfigCmd::Generate=>{Config::default().save(&a.config)?;println!("Generated {}",a.config.display())}},
Command::Identity{cmd}=>{let c=Config::load(&a.config)?;let p=PathBuf::from(c.security.identity_file);match cmd{IdentityCmd::Create=>println!("{}",serde_json::to_string_pretty(&identity::create(&p)?)?),IdentityCmd::Show=>{let k=identity::load(&p)?;println!("{}",serde_json::to_string_pretty(&identity::public(&k.verifying_key()))?)}}},
Command::Store{cmd}=>match cmd{StoreCmd::Add{file}=>{let c=Config::load(&a.config)?;println!("{}",serde_json::to_string_pretty(&store::add(&file,&PathBuf::from(c.storage.directory))?)?)},StoreCmd::Verify{file,hash}=>{store::verify(&file,&hash)?;println!("Verified")}},
Command::Manifest{cmd}=>match cmd{ManifestCmd::Create{file,name,version,format,license,output}=>{let c=Config::load(&a.config)?;let m=manifest::create(&file,&name,&version,&format,&license,&PathBuf::from(c.security.identity_file))?;manifest::write(&m,&output)?;println!("Signed manifest: {}",output.display())},ManifestCmd::Verify{manifest,file}=>{manifest::verify(&manifest,&file)?;println!("Signature and content verified")}},
Command::Node{cmd:NodeCmd::Status}=>{let c=Config::load(&a.config)?;println!("Node: {}\nNetwork enabled: {}\nP2P transport: not implemented yet\nRemote agent execution: disabled",c.node.name,c.network.enabled)},
Command::Version=>println!("NEXORA {}",env!("CARGO_PKG_VERSION"))}Ok(())}
