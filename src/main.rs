use clap::{Parser, Subcommand};
use nexora::{config::Config, identity, manifest, store, transfer::{self, ResumeState, TransferManifest, DEFAULT_PIECE_SIZE}};
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(name = "nexora", version, about = "NEXORA decentralized AI and agent network")]
struct Cli {
    #[arg(long, global = true, default_value = "nexora.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Init { #[arg(long)] force: bool },
    Config { #[command(subcommand)] cmd: ConfigCmd },
    Identity { #[command(subcommand)] cmd: IdentityCmd },
    Store { #[command(subcommand)] cmd: StoreCmd },
    Manifest { #[command(subcommand)] cmd: ManifestCmd },
    Transfer { #[command(subcommand)] cmd: TransferCmd },
    Node { #[command(subcommand)] cmd: NodeCmd },
    Version,
}
#[derive(Subcommand)]
enum ConfigCmd { Show, Validate, Generate }
#[derive(Subcommand)]
enum IdentityCmd { Create, Show }
#[derive(Subcommand)]
enum StoreCmd { Add { file: PathBuf }, Verify { file: PathBuf, hash: String } }
#[derive(Subcommand)]
enum ManifestCmd {
    Create {
        file: PathBuf,
        #[arg(long)] name: String,
        #[arg(long, default_value = "1.0.0")] version: String,
        #[arg(long)] format: String,
        #[arg(long, default_value = "SEE_LICENSE")] license: String,
        #[arg(long, default_value = "artifact.manifest.json")] output: PathBuf,
    },
    Verify { manifest: PathBuf, file: PathBuf },
}
#[derive(Subcommand)]
enum TransferCmd {
    Create {
        file: PathBuf,
        #[arg(long, default_value_t = DEFAULT_PIECE_SIZE)] piece_size: u32,
        #[arg(long, default_value = "transfer.manifest.json")] output: PathBuf,
    },
    Verify { manifest: PathBuf, file: PathBuf },
    ResumeInit { manifest: PathBuf, #[arg(long, default_value = "transfer.resume.json")] output: PathBuf },
    ResumeStatus { manifest: PathBuf, state: PathBuf },
}
#[derive(Subcommand)]
enum NodeCmd { Status }

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Cli::parse();
    match args.cmd {
        Command::Init { force } => {
            if args.config.exists() && !force { anyhow::bail!("Config exists; pass --force to replace"); }
            Config::default().save(&args.config)?;
            println!("Created {}", args.config.display());
        }
        Command::Config { cmd } => match cmd {
            ConfigCmd::Show => println!("{}", toml::to_string_pretty(&Config::load(&args.config)?)?),
            ConfigCmd::Validate => { Config::load(&args.config)?.validate()?; println!("Configuration valid"); }
            ConfigCmd::Generate => { Config::default().save(&args.config)?; println!("Generated {}", args.config.display()); }
        },
        Command::Identity { cmd } => {
            let config = Config::load(&args.config)?;
            let path = PathBuf::from(config.security.identity_file);
            match cmd {
                IdentityCmd::Create => println!("{}", serde_json::to_string_pretty(&identity::create(&path)?)?),
                IdentityCmd::Show => {
                    let key = identity::load(&path)?;
                    println!("{}", serde_json::to_string_pretty(&identity::public(&key.verifying_key()))?);
                }
            }
        }
        Command::Store { cmd } => match cmd {
            StoreCmd::Add { file } => {
                let config = Config::load(&args.config)?;
                println!("{}", serde_json::to_string_pretty(&store::add(&file, &PathBuf::from(config.storage.directory))?)?);
            }
            StoreCmd::Verify { file, hash } => { store::verify(&file, &hash)?; println!("Verified"); }
        },
        Command::Manifest { cmd } => match cmd {
            ManifestCmd::Create { file, name, version, format, license, output } => {
                let config = Config::load(&args.config)?;
                let signed = manifest::create(&file, &name, &version, &format, &license, &PathBuf::from(config.security.identity_file))?;
                manifest::write(&signed, &output)?;
                println!("Signed manifest: {}", output.display());
            }
            ManifestCmd::Verify { manifest, file } => { manifest::verify(&manifest, &file)?; println!("Signature and content verified"); }
        },
        Command::Transfer { cmd } => match cmd {
            TransferCmd::Create { file, piece_size, output } => {
                let bytes = fs::read(&file)?;
                let manifest = TransferManifest::from_bytes(&bytes, piece_size)?;
                fs::write(&output, serde_json::to_vec_pretty(&manifest)?)?;
                println!("Transfer manifest created: {} ({} pieces)", output.display(), manifest.piece_hashes.len());
            }
            TransferCmd::Verify { manifest, file } => {
                let manifest: TransferManifest = serde_json::from_slice(&fs::read(manifest)?)?;
                manifest.verify_complete(&fs::read(file)?)?;
                println!("Artifact and all pieces verified");
            }
            TransferCmd::ResumeInit { manifest, output } => {
                let manifest: TransferManifest = serde_json::from_slice(&fs::read(manifest)?)?;
                let state = ResumeState::new(&manifest)?;
                state.save(&output)?;
                println!("Resume state created: {} ({} pieces pending)", output.display(), state.remaining());
            }
            TransferCmd::ResumeStatus { manifest, state } => {
                let manifest: TransferManifest = serde_json::from_slice(&fs::read(manifest)?)?;
                let state = ResumeState::load(&state, &manifest)?;
                println!("Completed: {}\nRemaining: {}", state.piece_count - state.remaining(), state.remaining());
            }
        },
        Command::Node { cmd: NodeCmd::Status } => {
            let config = Config::load(&args.config)?;
            println!("Node: {}\nNetwork enabled: {}\nP2P transport: not implemented yet\nRemote agent execution: disabled", config.node.name, config.network.enabled);
        }
        Command::Version => println!("NEXORA {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}
