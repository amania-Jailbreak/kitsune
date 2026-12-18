//! Device drivers.
pub mod pl011;
pub mod uart;
pub mod virt_irq;
pub mod virtio_blk;

pub mod pl031;
#[cfg(feature = "pci-discovery")]
pub mod pci_discovery;
#[cfg(feature = "rtl8139-resource-probe")]
mod rtl8139_resource;
