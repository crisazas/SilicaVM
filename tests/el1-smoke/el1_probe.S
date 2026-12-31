// SPDX-License-Identifier: GPL-3.0-only
// Bare-metal ARM64 Linux-image-compatible EL1 hardware smoke test for SilicaVM.
// Executes in native hardware EL1 over Qualcomm Gunyah (/dev/gunyah) and probes
// SilicaVM's Rust qcom-sm8750 MMIO models at exact Sun v2 (SM8750) addresses:
//   1. CurrentEL == EL1 (0x4)
//   2. UFS QMP PHY PCS ready (0x01d805a8 bit 0 == 1)
//   3. UFSHCI 4.0 VER (0x01d84008 == 0x400) + HCE->HCS ready (0x0f)
//   4. TSENS0 sensor 0 (0x0c2280a0 == (1<<21)|350)
//   5. RPMh apps_rsc RSC_DRV_ID (0x16500000 == 0x00030000)
//   6. Adreno 830 KGSL Proxy (0x03d00010 == 0x43050a01, GMU == 0xbabeface)
//   7. Qualcomm GENI Debug UART TX (0x00a9c000) emitting "SILICAVM_EL1_PASS\n"
//   8. Clean PSCI SYSTEM_OFF (HVC 0x84000008)

.section .text.boot, "ax"
.global _start

_start:
    // Standard ARM64 Linux Image 64-byte header
    b       entry                   // 0x00: code0 (branch over header)
    .word   0                       // 0x04: code1
    .quad   0                       // 0x08: text_offset
    .quad   0x10000                 // 0x10: image_size (64 KiB)
    .quad   0x0a                    // 0x18: flags (LE, 4K pages, anywhere)
    .quad   0                       // 0x20: res2
    .quad   0                       // 0x28: res3
    .quad   0                       // 0x30: res4
    .ascii  "ARM\x64"               // 0x38: magic
    .word   0                       // 0x3c: res5

entry:
    // 1. Verify CurrentEL == EL1 (CurrentEL[3:2] == 1 -> value 0x4)
    mrs     x1, CurrentEL
    and     x1, x1, #0xc
    cmp     x1, #0x4
    b.ne    fail_el

    // 2. Probe UFS QMP v4 PHY at 0x01d80000 (PCS_READY_STATUS at +0x5a8)
    movz    x2, #0x0000
    movk    x2, #0x01d8, lsl #16
    ldr     w3, [x2, #0x5a8]
    tst     w3, #1
    b.eq    fail_ufs

    // 3. Probe UFSHCI 4.0 at 0x01d84000
    movz    x2, #0x4000
    movk    x2, #0x01d8, lsl #16
    ldr     w3, [x2, #0x08]         // REG_UFS_VERSION
    cmp     w3, #0x400
    b.ne    fail_ufs
    mov     w4, #1
    str     w4, [x2, #0x34]         // REG_CONTROLLER_ENABLE = 1
    ldr     w3, [x2, #0x30]         // REG_CONTROLLER_STATUS
    cmp     w3, #0x0f
    b.ne    fail_ufs

    // 4. Probe TSENS0 v2.4 at 0x0c228000 (sensor 0 at +0xa0)
    movz    x2, #0x8000
    movk    x2, #0x0c22, lsl #16
    ldr     w3, [x2, #0xa0]
    movz    w4, #350
    movk    w4, #0x0020, lsl #16    // TSENS_VALID_BIT (1<<21) | 350
    cmp     w3, w4
    b.ne    fail_tsens

    // 5. Probe RPMh apps_rsc at 0x16500000 (RSC_DRV_ID == 0x00030000)
    movz    x2, #0x0000
    movk    x2, #0x1650, lsl #16
    ldr     w3, [x2, #0x00]
    movz    w4, #0x0000
    movk    w4, #0x0003, lsl #16
    cmp     w3, w4
    b.ne    fail_rpmh

    // 6. Probe Adreno 830 KGSL Proxy at 0x03d00000 (RBBM_CHIP_ID + GMU ready)
    movz    x2, #0x0000
    movk    x2, #0x03d0, lsl #16
    ldr     w3, [x2, #0x10]         // REG_RBBM_CHIP_ID (0x0004 * 4)
    movz    w4, #0x0a01
    movk    w4, #0x4305, lsl #16    // ADRENO_830V2_CHIP_ID
    cmp     w3, w4
    b.ne    fail_gpu
    movz    x2, #0xe070
    movk    x2, #0x03d7, lsl #16    // REG_GMU_CM3_FW_INIT_RESULT (0x03d00000 + 0x1f81c*4)
    ldr     w3, [x2]
    movz    w4, #0xface
    movk    w4, #0xbabe, lsl #16    // GMU_FW_INIT_PASS
    cmp     w3, w4
    b.ne    fail_gpu

    // All hardware EL1 + SM8750 + Adreno 830 MMIO checks passed!
    adr     x5, msg_pass
    mov     w6, #18                 // len("SILICAVM_EL1_PASS\n")
    bl      geni_uart_write
    b       shutdown

fail_el:
    adr     x5, msg_fail_el
    mov     w6, #16
    bl      geni_uart_write
    b       shutdown

fail_ufs:
    adr     x5, msg_fail_ufs
    mov     w6, #17
    bl      geni_uart_write
    b       shutdown

fail_tsens:
    adr     x5, msg_fail_tsens
    mov     w6, #19
    bl      geni_uart_write
    b       shutdown

fail_rpmh:
    adr     x5, msg_fail_rpmh
    mov     w6, #18
    bl      geni_uart_write
    b       shutdown

fail_gpu:
    adr     x5, msg_fail_gpu
    mov     w6, #18
    bl      geni_uart_write

shutdown:
    // PSCI_0_2_FN_SYSTEM_OFF = 0x84000008 via HVC
    movz    x0, #0x0008
    movk    x0, #0x8400, lsl #16
    hvc     #0
1:
    wfi
    b       1b

// Write w6 bytes from x5 to Qualcomm GENI Debug UART at 0x00a9c000
geni_uart_write:
    movz    x10, #0xc000
    movk    x10, #0x00a9, lsl #16
    str     w6, [x10, #0x270]       // SE_GENI_TX_TRANS_LEN
    movz    w11, #0x0000
    movk    w11, #0x0800, lsl #16   // UART_START_TX (1 << 27)
    str     w11, [x10, #0x600]      // SE_GENI_M_CMD0
.Ltx_loop:
    cbz     w6, .Ltx_done
    mov     w12, #0
    mov     w13, #0                 // shift = 0, 8, 16, 24
    mov     w14, #4
.Lpack:
    cbz     w6, .Lpush
    cbz     w14, .Lpush
    ldrb    w15, [x5], #1
    lsl     w15, w15, w13
    orr     w12, w12, w15
    add     w13, w13, #8
    sub     w14, w14, #1
    sub     w6, w6, #1
    b       .Lpack
.Lpush:
    str     w12, [x10, #0x700]      // SE_GENI_TX_FIFON
    b       .Ltx_loop
.Ltx_done:
    ret

.balign 4
msg_pass:
    .ascii  "SILICAVM_EL1_PASS\n"
msg_fail_el:
    .ascii  "SILICAVM_FAIL_E\n"
msg_fail_ufs:
    .ascii  "SILICAVM_FAIL_UF\n"
msg_fail_tsens:
    .ascii  "SILICAVM_FAIL_TSEN\n"
msg_fail_rpmh:
    .ascii  "SILICAVM_FAIL_RPM\n"
msg_fail_gpu:
    .ascii  "SILICAVM_FAIL_GPU\n"
