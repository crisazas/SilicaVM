// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm GENI Debug UART MMIO model (`qcom,geni-debug-uart`) for SM8750.
//! Captures earlycon/console output cleanly on the host without exposing `virtio-console`.

use core_bus::{AccessWidth, MmioDevice, MmioRange, SmcResult};

use crate::mink_qtee::MinkInvokeTrace;
use crate::qsee_smc::{
    Sm8750SmcMailboxBank, GENI_SMC_MAILBOX_END, GENI_SMC_MAILBOX_OFFSET,
};

const SE_GENI_STATUS: u64 = 0x0040;
const SE_GENI_TX_FIFON: u64 = 0x0700;
const SE_GENI_TX_FIFO_STATUS: u64 = 0x0800;
const SE_GENI_M_IRQ_STATUS: u64 = 0x0610;
const SE_GENI_M_IRQ_CLEAR: u64 = 0x0618;
const SE_GENI_M_CMD0: u64 = 0x0600;
const SE_GENI_TX_TRANS_LEN: u64 = 0x0270;
const GENI_HW_PARAM_0: u64 = 0x0e24;

// TX_FIFO_DEPTH = 16 words, width = 32-bit
const HW_PARAM_0_DEFAULT: u32 = 16 << 16;
const M_CMD_DONE_EN: u32 = 1 << 0;

pub struct Sm8750GeniUart {
    base: u64,
    m_irq_status: u32,
    tx_trans_len: u32,
    tx_remaining: usize,
    output: Vec<u8>,
    smc_bank: Sm8750SmcMailboxBank,
}

impl Sm8750GeniUart {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            m_irq_status: 0,
            tx_trans_len: 0,
            tx_remaining: 0,
            output: Vec::new(),
            smc_bank: Sm8750SmcMailboxBank::default(),
        }
    }

    pub fn take_smc_log(&mut self) -> Vec<([u64; 4], SmcResult)> {
        self.smc_bank.take_recent_log()
    }

    pub fn take_mink_traces(&mut self) -> Vec<MinkInvokeTrace> {
        self.smc_bank.take_mink_traces()
    }

    /// Write helper allowing the VMM (`crosvm`) to provide `GuestMemory` read/write
    /// callbacks when a Gunyah SMC mailbox doorbell triggers a MINK QTEE invoke.
    pub fn write_with_mem<R, W>(
        &mut self,
        offset: u64,
        width: AccessWidth,
        value: u64,
        read_mem: R,
        write_mem: W,
    ) where
        R: FnMut(u64, &mut [u8]) -> Result<(), String>,
        W: FnMut(u64, &[u8]) -> Result<(), String>,
    {
        if (GENI_SMC_MAILBOX_OFFSET..GENI_SMC_MAILBOX_END).contains(&offset) {
            self.smc_bank
                .write_rel_with_mem(offset - GENI_SMC_MAILBOX_OFFSET, value, read_mem, write_mem);
            return;
        }
        self.write(offset, width, value);
    }

    pub fn smc_total_calls(&self) -> u64 {
        self.smc_bank.smc_handler().total_calls()
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn output_str(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }
}

impl MmioDevice for Sm8750GeniUart {
    fn debug_label(&self) -> &'static str {
        "sm8750-geni-uart"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: 0x4000,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        if (GENI_SMC_MAILBOX_OFFSET..GENI_SMC_MAILBOX_END).contains(&offset) {
            return self.smc_bank.read_rel(offset - GENI_SMC_MAILBOX_OFFSET);
        }
        match offset {
            SE_GENI_STATUS => 0, // Idle / ready
            SE_GENI_TX_FIFO_STATUS => 0, // Empty TX FIFO (always ready for writes)
            SE_GENI_M_IRQ_STATUS => u64::from(self.m_irq_status),
            SE_GENI_TX_TRANS_LEN => u64::from(self.tx_trans_len),
            GENI_HW_PARAM_0 => u64::from(HW_PARAM_0_DEFAULT),
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        if (GENI_SMC_MAILBOX_OFFSET..GENI_SMC_MAILBOX_END).contains(&offset) {
            self.smc_bank
                .write_rel(offset - GENI_SMC_MAILBOX_OFFSET, value);
            return;
        }
        let val32 = value as u32;
        match offset {
            SE_GENI_TX_TRANS_LEN => {
                self.tx_trans_len = val32;
                self.tx_remaining = val32 as usize;
            }
            SE_GENI_M_CMD0 => {
                // Start TX command; mark done immediately once bytes drain
                if self.tx_remaining == 0 {
                    self.m_irq_status |= M_CMD_DONE_EN;
                }
            }
            SE_GENI_TX_FIFON => {
                let bytes = val32.to_le_bytes();
                let count = if self.tx_remaining > 0 {
                    self.tx_remaining.min(4)
                } else {
                    1
                };
                self.output.extend_from_slice(&bytes[..count]);
                self.tx_remaining = self.tx_remaining.saturating_sub(count);
                if self.tx_remaining == 0 {
                    self.m_irq_status |= M_CMD_DONE_EN;
                }
            }
            SE_GENI_M_IRQ_CLEAR => {
                self.m_irq_status &= !val32;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_geni_tx_bytes() {
        let mut uart = Sm8750GeniUart::new(0x00a9_0000);
        uart.write(SE_GENI_TX_TRANS_LEN, AccessWidth::U32, 4);
        uart.write(SE_GENI_M_CMD0, AccessWidth::U32, 1 << 27);
        let word = u32::from_le_bytes(*b"OK!\n");
        uart.write(SE_GENI_TX_FIFON, AccessWidth::U32, u64::from(word));
        assert_eq!(uart.output_str(), "OK!\n");
        assert_ne!(uart.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32) & 1, 0);
        uart.write(SE_GENI_M_IRQ_CLEAR, AccessWidth::U32, 1);
        assert_eq!(uart.read(SE_GENI_M_IRQ_STATUS, AccessWidth::U32), 0);
    }

    #[test]
    fn routes_per_vcpu_smc_mailbox_slots() {
        let mut uart = Sm8750GeniUart::new(0x00a9_c000);
        // vCPU slot 3 -> offset 0x0a00 + 3 * 0x40 = 0x0ac0
        let slot3 = GENI_SMC_MAILBOX_OFFSET + 3 * 0x40;
        uart.write(slot3 + 0x00, AccessWidth::U64, 0xc200_0601); // IS_CALL_AVAIL
        uart.write(slot3 + 0x08, AccessWidth::U64, 1);
        uart.write(slot3 + 0x10, AccessWidth::U64, 0x0200_0601);
        uart.write(slot3 + 0x38, AccessWidth::U64, 0); // x7 triggers dispatch
        assert_eq!(uart.read(slot3 + 0x00, AccessWidth::U64), 0); // QCOM_SCM_SUCCESS
        assert_eq!(uart.read(slot3 + 0x08, AccessWidth::U64), 1); // call available
        assert_eq!(uart.smc_total_calls(), 1);
    }
}
