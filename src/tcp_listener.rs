//! Bounded TCP listener and connection lifecycle manager.
use crate::tcp_transport::NoiseTcpSession;
use std::{
    io,
    net::{SocketAddr,TcpListener},
    sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}},
    thread::{self,JoinHandle},
    time::Duration,
};

pub const DEFAULT_MAX_CONNECTIONS:usize=64;
pub const ACCEPT_POLL_INTERVAL:Duration=Duration::from_millis(20);

type SessionHandler=dyn Fn(NoiseTcpSession)+Send+Sync+'static;

/// Owns a TCP accept loop. Each accepted connection gets one bounded worker thread.
/// The callback must perform signed identity binding and trust authorization before
/// processing any application protocol messages.
pub struct TcpNodeListener {
    address:SocketAddr,
    stop:Arc<AtomicBool>,
    worker:Option<JoinHandle<()>>,
}

impl TcpNodeListener {
    pub fn bind(
        address:SocketAddr,
        local_noise_private:Vec<u8>,
        max_connections:usize,
        io_timeout:Duration,
        handler:Arc<SessionHandler>,
    )->anyhow::Result<Self> {
        if max_connections==0 { anyhow::bail!("Maximum connections must be positive"); }
        if io_timeout.is_zero() { anyhow::bail!("I/O timeout must be positive"); }
        if local_noise_private.len()!=32 { anyhow::bail!("Noise static private key must be 32 bytes"); }
        let listener=TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let bound=listener.local_addr()?;
        let stop=Arc::new(AtomicBool::new(false));
        let stop_thread=Arc::clone(&stop);
        let active=Arc::new(AtomicUsize::new(0));
        let worker=thread::Builder::new().name("nexora-tcp-accept".into()).spawn(move|| {
            let mut workers:Vec<JoinHandle<()>>=Vec::new();
            while !stop_thread.load(Ordering::Acquire) {
                workers.retain(|worker| {
                    if worker.is_finished() { let _=worker.join(); false } else { true }
                });
                match listener.accept() {
                    Ok((stream,_remote)) => {
                        let reserved=active.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|
                            if n<max_connections { Some(n+1) } else { None }
                        ).is_ok();
                        if !reserved { drop(stream); continue; }
                        let key=local_noise_private.clone();
                        let callback=Arc::clone(&handler);
                        let active_worker=Arc::clone(&active);
                        match thread::Builder::new().name("nexora-tcp-peer".into()).spawn(move|| {
                            struct Slot(Arc<AtomicUsize>);
                            impl Drop for Slot {
                                fn drop(&mut self) { self.0.fetch_sub(1,Ordering::AcqRel); }
                            }
                            let _slot=Slot(active_worker);
                            if let Ok(session)=NoiseTcpSession::accept(stream,&key,io_timeout) {
                                callback(session);
                            }
                        }) {
                            Ok(join)=>workers.push(join),
                            Err(_)=>{ active.fetch_sub(1,Ordering::AcqRel); }
                        }
                    }
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        if stop_thread.load(Ordering::Acquire) { break; }
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                }
            }
            for worker in workers { let _=worker.join(); }
        })?;
        Ok(Self{address:bound,stop,worker:Some(worker)})
    }

    pub fn local_addr(&self)->SocketAddr { self.address }

    /// Stop accepting new connections and wait for active session callbacks to finish.
    pub fn shutdown(mut self)->anyhow::Result<()> {
        self.stop.store(true,Ordering::Release);
        if let Some(worker)=self.worker.take() {
            worker.join().map_err(|_|anyhow::anyhow!("TCP listener worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for TcpNodeListener {
    fn drop(&mut self) {
        self.stop.store(true,Ordering::Release);
        if let Some(worker)=self.worker.take() { let _=worker.join(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise_transport::generate_static_keypair;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn listener_binds_ephemeral_port_and_shuts_down() {
        let key=generate_static_keypair().unwrap();
        let calls=Arc::new(AtomicUsize::new(0));
        let counter=Arc::clone(&calls);
        let handler:Arc<SessionHandler>=Arc::new(move|_session| {
            counter.fetch_add(1,Ordering::SeqCst);
        });
        let listener=TcpNodeListener::bind(
            "127.0.0.1:0".parse().unwrap(),key.private,2,Duration::from_secs(2),handler
        ).unwrap();
        assert_ne!(listener.local_addr().port(),0);
        listener.shutdown().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst),0);
    }

    #[test]
    fn rejects_zero_connection_limit() {
        let key=generate_static_keypair().unwrap();
        let handler:Arc<SessionHandler>=Arc::new(|_|{});
        assert!(TcpNodeListener::bind(
            "127.0.0.1:0".parse().unwrap(),key.private,0,Duration::from_secs(1),handler
        ).is_err());
    }
}
