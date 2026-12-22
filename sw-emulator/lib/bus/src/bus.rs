/*++

Licensed under the Apache-2.0 license.

File Name:

    bus.rs

Abstract:

    File contains definition of the Bus trait.

--*/

use crate::Event;

use caliptra_emu_types::{RvAddr, RvData, RvSize};
use std::{rc::Rc, sync::mpsc};

#[allow(unused)]
pub trait EventListener {
    fn incoming_event(&mut self, _event: Rc<Event>) {
        // By default, do nothing
    }
}

#[allow(unused)]
pub trait EventSender {
    fn register_outgoing_events(&mut self, _sender: mpsc::Sender<Event>) {
        // By default, do nothing
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum BusError {
    /// Instruction access exception
    InstrAccessFault,

    /// Load address misaligned exception
    LoadAddrMisaligned,

    /// Load access fault exception
    LoadAccessFault,

    /// Store address misaligned exception
    StoreAddrMisaligned,

    /// Store access fault exception
    StoreAccessFault,
}

/// Represents an abstract memory bus. Used to read and write from RAM and
/// peripheral addresses.
pub trait Bus {
    /// Read data of specified size from given address
    ///
    /// # Arguments
    ///
    /// * `size` - Size of the read
    /// * `addr` - Address to read from
    ///
    /// # Error
    ///
    /// * `BusError` - Exception with cause `BusError::LoadAccessFault` or `BusError::LoadAddrMisaligned`
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError>;

    /// Write data of specified size to given address
    ///
    /// # Arguments
    ///
    /// * `size` - Size of the write
    /// * `addr` - Address to write
    /// * `val` - Data to write
    ///
    /// # Error
    ///
    /// * `BusError` - Exception with cause `BusError::StoreAccessFault` or `BusError::StoreAddrMisaligned`
    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError>;

    /// Fetch the instruction word at `addr`, which must be 4-byte aligned.
    /// The default is a word [`Bus::read`]. A bus whose `read` applies rules
    /// that only hold for loads overrides this, and a bus that wraps such a
    /// bus forwards it.
    ///
    /// # Error
    ///
    /// * `BusError` - The errors of [`Bus::read`]
    fn read_instr(&mut self, addr: RvAddr) -> Result<RvData, BusError> {
        self.read(RvSize::Word, addr)
    }

    /// This method is used to notify peripherals of the passage of time. The
    /// owner of this bus MAY call this function periodically, or in response to
    /// a previously scheduled timer event.
    fn poll(&mut self) {
        // By default, do nothing
    }

    fn warm_reset(&mut self) {
        // By default, do nothing
    }

    fn update_reset(&mut self) {
        // By default, do nothing
    }

    fn incoming_event(&mut self, _event: Rc<Event>) {
        // By default, do nothing
    }

    fn register_outgoing_events(&mut self, _sender: mpsc::Sender<Event>) {
        // By default, do nothing
    }
}
