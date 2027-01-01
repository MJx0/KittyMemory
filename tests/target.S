.macro fn name
.p2align 4
.globl \name
.type \name, %function
\name:
.endm
.text
fn t_plain
    add x0, x0, #1
    add x0, x0, #2
    ret
fn t_tiny
    ret
fn t_adr
    adr x1, d_word
    ldr w2, [x1]
    add x0, x0, x2
    ret
fn t_adrp
    adrp x1, d_word
    add x1, x1, :lo12:d_word
    ldr w2, [x1]
    add x0, x0, x2
    ret
fn t_b
    b t_plain
fn t_cbz
    cbz x0, 1f
    add x0, x0, #10
    ret
1:  mov x0, #77
    ret
fn t_cbnz_w
    cbnz w0, 1f
    mov x0, #5
    ret
1:  add x0, x0, #20
    ret
fn t_tbz
    tbz x0, #0, 1f
    add x0, x0, #30
    ret
1:  add x0, x0, #40
    ret
fn t_tbnz_high
    tbnz x0, #40, 1f
    add x0, x0, #1
    ret
1:  mov x0, #88
    ret
fn t_ldr_w
    ldr w1, d_word
    add x0, x0, x1
    ret
fn t_ldr_x
    ldr x1, d_quad
    add x0, x0, x1
    ret
fn t_ldrsw
    ldrsw x1, d_neg
    add x0, x0, x1
    ret
fn t_ldr_s
    ldr s1, d_word
    fmov w1, s1
    add x0, x0, x1
    ret
fn t_ldr_d
    ldr d1, d_quad
    fmov x1, d1
    add x0, x0, x1
    ret
fn t_ldr_q
    ldr q1, d_quad
    mov x1, v1.d[1]
    add x0, x0, x1
    ret
fn t_prfm
    prfm pldl1keep, d_word
    add x0, x0, #6
    ret
fn t_bti
    hint #34
    add x0, x0, #7
    ret
fn t_back
    b 1f
    nop
1:  add x0, x0, #8
    ret
fn t_bcond
    b.eq 1f
    mov x0, #1
    ret
1:  mov x0, #2
    ret
fn t_bl
    bl 1f
    add x0, x0, #9
    br x10
1:  add x0, x0, #100
    ret
fn t_udf
    .word 0
    ret
fn call_flags
    cmp x1, x2
    br x0
fn call_bl
    stp x29, x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    adr x10, 1f
    br x9
1:  ldp x29, x30, [sp], #16
    ret
.p2align 4
d_quad: .quad 0x1234567890
        .quad 0x77
d_word: .word 1000
d_neg:  .word -3
.section .note.GNU-stack,"",%progbits
