use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MftEvent {
    SftpUploaded {
        partner_id: String,
        virtual_path: String,
        local_path: PathBuf,
        bytes: u64,
        sha256: String,
    },
    As2Received {
        partner_id: String,
        message_id: String,
        local_path: PathBuf,
        bytes: u64,
        sha256: String,
        mic: String,
    },
    WorkflowCompleted {
        workflow_id: String,
        run_id: String,
        status: String,
        shadow_mode: bool,
    },
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<MftEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }

    pub fn publish(&self, event: MftEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MftEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(4096)
    }
}
