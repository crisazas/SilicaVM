// SPDX-License-Identifier: GPL-3.0-only

//! Qualcomm GENI Debug UART MMIO model (`qcom,geni-debug-uart`) for SM8750.
//! Captures earlycon/console output cleanly on the host without exposing `virtio-console`.

use core_bus::{AccessWidth, MmioDevice, MmioRange};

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
}

impl Sm8750GeniUart {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            m_irq_status: 0,
            tx_trans_len: 0,
            tx_remaining: 0,
            output: Vec::new(),
        }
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
}
