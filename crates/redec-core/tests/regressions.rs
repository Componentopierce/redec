//! Regression tests for decompiler correctness, on small hand-assembled functions.

//     sub rcx, rdx
//     je done
//     inc rdx
// done:
//     mov rax, rcx
//     ret
const LIVE_OUT: &[u8] = &[
    0x48, 0x29, 0xd1, 0x74, 0x03, 0x48, 0xff, 0xc2, 0x48, 0x89, 0xc8, 0xc3,
];

//     add rdx, rcx
//     mov rcx, [rbx]
//     call 0x140001800
//     ret
const STALE_ARG: &[u8] = &[
    0x48, 0x01, 0xca, 0x48, 0x8b, 0x0b, 0xe8, 0xf5, 0x07, 0x00, 0x00, 0xc3,
];

//     div rsi
//     mov r14, rdx
//     mov rax, r14
//     ret
const DIV_REMAINDER: &[u8] = &[
    0x48, 0xf7, 0xf6, 0x49, 0x89, 0xd6, 0x4c, 0x89, 0xf0, 0xc3,
];

//     mov rcx, 7
//     mov r10, rcx
//     call 0x140001800
//     mov rax, rcx
//     ret
const CALL_CLOBBER: &[u8] = &[
    0xb9, 0x07, 0x00, 0x00, 0x00, 0x49, 0x89, 0xca, 0xe8, 0xf3, 0x07, 0x00,
    0x00, 0x48, 0x89, 0xc8, 0xc3,
];

//     push rbx
//     mov rbx, rcx
//     call 0x140001800
//     mov rcx, rbx
//     pop rbx
//     jmp 0x140001900
const TAIL_CALL: &[u8] = &[
    0x53, 0x48, 0x89, 0xcb, 0xe8, 0xf7, 0x07, 0x00, 0x00, 0x48, 0x89, 0xd9,
    0x5b, 0xe9, 0xee, 0x08, 0x00, 0x00,
];

//     test ecx, ecx
//     je 0x140001900
//     mov eax, 1
//     ret
const COND_TAIL_CALL: &[u8] = &[
    0x85, 0xc9, 0x0f, 0x84, 0xf8, 0x08, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00,
    0x00, 0xc3,
];

//     cmp ecx, 2
//     ja no_case
//     lea rdx, [rel $$ - 0x1000]
//     mov eax, ecx
//     mov eax, [rdx+rax*4+0x2000]
//     add rax, rdx
//     jmp rax
// case0:
//     mov eax, 10
//     ret
// case1:
//     mov eax, 11
//     ret
// case2:
//     mov eax, 12
//     ret
// no_case:
//     xor eax, eax
//     ret
const SWITCH: &[u8] = &[
    0x83, 0xf9, 0x02, 0x77, 0x27, 0x48, 0x8d, 0x15, 0xf4, 0xef, 0xff, 0xff,
    0x89, 0xc8, 0x8b, 0x84, 0x82, 0x00, 0x20, 0x00, 0x00, 0x48, 0x01, 0xd0,
    0xff, 0xe0, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x0b, 0x00, 0x00,
    0x00, 0xc3, 0xb8, 0x0c, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3,
];

//     lea eax, [rcx-1]
//     cmp eax, 2
//     ja no_case
//     cdqe
//     lea rdx, [rel $$ - 0x1000]
//     mov eax, [rdx+rax*4+0x2000]
//     add rax, rdx
//     jmp rax
// case0:
//     mov eax, 10
//     ret
// case1:
//     mov eax, 11
//     ret
// case2:
//     mov eax, 12
//     ret
// no_case:
//     xor eax, eax
//     ret
const SWITCH_WIDENED: &[u8] = &[
    0x8d, 0x41, 0xff, 0x83, 0xf8, 0x02, 0x77, 0x27, 0x48, 0x98, 0x48, 0x8d,
    0x15, 0xef, 0xef, 0xff, 0xff, 0x8b, 0x84, 0x82, 0x00, 0x20, 0x00, 0x00,
    0x48, 0x01, 0xd0, 0xff, 0xe0, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, 0xb8,
    0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x0c, 0x00, 0x00, 0x00, 0xc3, 0x31,
    0xc0, 0xc3,
];

//     movsx rax, byte [rcx]
//     lea rdx, [rel $$ - 0x1000]
//     mov eax, [rdx+rax*4+0x2000]
//     add rax, rdx
//     jmp rax
// case0:
//     mov eax, 10
//     ret
// case1:
//     mov eax, 11
//     ret
// case2:
//     mov eax, 12
//     ret
const SWITCH_BYTE_INDEX: &[u8] = &[
    0x48, 0x0f, 0xbe, 0x01, 0x48, 0x8d, 0x15, 0xf5, 0xef, 0xff, 0xff, 0x8b,
    0x84, 0x82, 0x00, 0x20, 0x00, 0x00, 0x48, 0x01, 0xd0, 0xff, 0xe0, 0xb8,
    0x0a, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8,
    0x0c, 0x00, 0x00, 0x00, 0xc3,
];

//     cmp ecx, 2
//     ja no_case
//     mov eax, ecx
//     mov eax, [rdi+rax*4+0x2000]
//     add rax, rdi
//     jmp rax
// case0:
//     mov eax, 10
//     ret
// case1:
//     mov eax, 11
//     ret
// case2:
//     mov eax, 12
//     ret
// no_case:
//     xor eax, eax
//     ret
const SWITCH_FAR_BASE: &[u8] = &[
    0x83, 0xf9, 0x02, 0x77, 0x20, 0x89, 0xc8, 0x8b, 0x84, 0x87, 0x00, 0x20,
    0x00, 0x00, 0x48, 0x01, 0xf8, 0xff, 0xe0, 0xb8, 0x0a, 0x00, 0x00, 0x00,
    0xc3, 0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x0c, 0x00, 0x00, 0x00,
    0xc3, 0x31, 0xc0, 0xc3,
];

//     lea rdx, [rel $$ - 0x1000]
//     mov eax, ecx
//     sub rsp, 8
//     mov eax, [rdx+rax*4+0x2000]
//     add rax, rdx
//     jmp rax
//     mov eax, 10
//     ret
const SWITCH_UNBOUNDED: &[u8] = &[
    0x48, 0x8d, 0x15, 0xf9, 0xef, 0xff, 0xff, 0x89, 0xc8, 0x48, 0x83, 0xec,
    0x08, 0x8b, 0x84, 0x82, 0x00, 0x20, 0x00, 0x00, 0x48, 0x01, 0xd0, 0xff,
    0xe0, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,
];

//     push rbx
//     sub rsp, 0x40
//     mov qword [rsp+0x20], 5
//     lea rax, [rsp+0x30]
//     mov [rsp+0x28], rax
//     mov ecx, 1
//     mov edx, 2
//     mov r8d, 3
//     mov r9d, 4
//     call 0x140001800
//     add rsp, 0x40
//     pop rbx
//     ret
const STACK_ARGS: &[u8] = &[
    0x53, 0x48, 0x83, 0xec, 0x40, 0x48, 0xc7, 0x44, 0x24, 0x20, 0x05, 0x00,
    0x00, 0x00, 0x48, 0x8d, 0x44, 0x24, 0x30, 0x48, 0x89, 0x44, 0x24, 0x28,
    0xb9, 0x01, 0x00, 0x00, 0x00, 0xba, 0x02, 0x00, 0x00, 0x00, 0x41, 0xb8,
    0x03, 0x00, 0x00, 0x00, 0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, 0xe8, 0xcd,
    0x07, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x40, 0x5b, 0xc3,
];

//     mov rax, rsp
//     jmp 0x140001100
const CHUNK_ROOT: &[u8] = &[
    0x48, 0x89, 0xe0, 0xe9, 0xf8, 0x00, 0x00, 0x00,
];

//     mov ecx, 9
//     call 0x140001800
//     ret
const CHUNK_TAIL: &[u8] = &[
    0xb9, 0x09, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x06, 0x00, 0x00, 0xc3,
];

//     cmp rcx, 5
//     mov rcx, rdx
//     je skip
//     mov eax, 1
//     ret
// skip:
//     mov rax, rcx
//     ret
const FLAGS_STALE: &[u8] = &[
    0x48, 0x83, 0xf9, 0x05, 0x48, 0x89, 0xd1, 0x74, 0x06, 0xb8, 0x01, 0x00,
    0x00, 0x00, 0xc3, 0x48, 0x89, 0xc8, 0xc3,
];

// outer:
//     dec rcx
//     je out
// inner:
//     dec rdx
//     je out
//     test r8, r8
//     jne inner
//     jmp outer
// out:
//     xor eax, eax
//     ret
const NESTED_LOOP_EXIT: &[u8] = &[
    0x48, 0xff, 0xc9, 0x74, 0x0c, 0x48, 0xff, 0xca, 0x74, 0x07, 0x4d, 0x85,
    0xc0, 0x75, 0xf6, 0xeb, 0xef, 0x31, 0xc0, 0xc3,
];

use redec_core::func::{discover, Function};
use redec_core::loader::{Binary, Section};
use redec_core::{decompile_function, Arch, DecompiledFunction, Resolver};
use std::collections::{HashMap, HashSet};

const BASE: u64 = 0x1_4000_0000;
const TEXT: u64 = BASE + 0x1000;
const RDATA: u64 = BASE + 0x2000;

/// A minimal x64 image: code at the given addresses, plus `.rdata`.
fn image(code: &[(u64, &[u8])], rdata: &[u8], roots: &[(u64, u64)]) -> Binary {
    let mut text = vec![0xccu8; 0x1000];
    let mut pdata = Vec::new();
    for (va, bytes) in code {
        let at = (*va - TEXT) as usize;
        text[at..at + bytes.len()].copy_from_slice(bytes);
        pdata.push((*va, *va + bytes.len() as u64));
    }
    pdata.sort_unstable();
    Binary {
        path: "fixture".into(),
        arch: Arch::X64,
        image_base: BASE,
        entry: 0,
        sections: vec![
            Section {
                name: ".text".into(),
                va: TEXT,
                size: 0x1000,
                executable: true,
                data: text,
            },
            Section {
                name: ".rdata".into(),
                va: RDATA,
                size: rdata.len() as u64,
                executable: false,
                data: rdata.to_vec(),
            },
        ],
        symbols: Vec::new(),
        pdata,
        imports: Vec::new(),
        chunk_roots: roots.iter().copied().collect::<HashMap<_, _>>(),
        noreturn_slots: HashSet::new(),
    }
}

fn function(bin: &Binary, va: u64) -> Function {
    discover(bin, None)
        .into_iter()
        .find(|f| f.va == va)
        .expect("function discovered")
}

fn decompile(code: &[u8]) -> DecompiledFunction {
    let bin = image(&[(TEXT, code)], &[], &[]);
    let f = function(&bin, TEXT);
    decompile_function(&bin, &f, &Resolver::none())
}

fn assert_has(c: &str, needle: &str) {
    assert!(c.contains(needle), "missing `{needle}` in:\n{c}");
}

fn assert_lacks(c: &str, needle: &str) {
    assert!(!c.contains(needle), "unexpected `{needle}` in:\n{c}");
}

#[test]
fn value_live_into_a_later_block_is_kept() {
    let c = decompile(LIVE_OUT).structured_c;
    assert_has(&c, "rcx = (rcx - rdx);");
}

#[test]
fn argument_is_not_rewritten_after_its_input_changes() {
    let c = decompile(STALE_ARG).structured_c;
    // Both arguments read the values from before the call, so `rcx` in the
    // second one is the parameter, not the first argument.
    assert_has(&c, "sub_140001800(*(uint64_t*)(rbx), (rdx + rcx))");
    assert_lacks(&c, "((rdx + rcx) + rcx)");
}

#[test]
fn division_remainder_uses_the_original_dividend() {
    let c = decompile(DIV_REMAINDER).structured_c;
    assert_has(&c, "(rax % rsi)");
    assert_lacks(&c, "/ rsi) % rsi");
}

#[test]
fn calls_clobber_volatile_registers() {
    let c = decompile(CALL_CLOBBER).structured_c;
    assert_lacks(&c, "return 7;");
    assert_has(&c, "return rcx;");
}

#[test]
fn tail_call_and_its_parameter_survive() {
    let c = decompile(TAIL_CALL).structured_c;
    assert_has(&c, "sub_140001800(");
    assert_has(&c, "sub_140001900(rbx)");
    assert_has(&c, "sub_140001000(int64_t rcx)");
}

#[test]
fn conditional_tail_call_survives() {
    let c = decompile(COND_TAIL_CALL).structured_c;
    assert_has(&c, "sub_140001900(");
}

#[test]
fn proven_jump_table_recovers_every_case() {
    let (case0, case1, case2) = (0x101au32, 0x1020u32, 0x1026u32);
    let table: Vec<u8> = [case0, case1, case2]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let bin = image(&[(TEXT, SWITCH)], &table, &[]);
    let f = function(&bin, TEXT);
    let d = decompile_function(&bin, &f, &Resolver::none());
    assert_eq!(d.cfg.switches.len(), 1);
    let want: Vec<u64> = [case0, case1, case2].iter().map(|v| BASE + *v as u64).collect();
    assert_eq!(d.cfg.switches[0].targets, want);
    assert!(d.limitations.is_empty(), "{:?}", d.limitations);
    for needle in ["case 0:", "case 1:", "case 2:", "return 10;", "return 11;", "return 12;"] {
        assert_has(&d.structured_c, needle);
    }
}

#[test]
fn jump_table_index_widened_by_cdqe_is_recovered() {
    let (case0, case1, case2) = (0x101du32, 0x1023u32, 0x1029u32);
    let table: Vec<u8> = [case0, case1, case2]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let bin = image(&[(TEXT, SWITCH_WIDENED)], &table, &[]);
    let f = function(&bin, TEXT);
    let d = decompile_function(&bin, &f, &Resolver::none());
    assert_eq!(d.cfg.switches.len(), 1, "{}", d.structured_c);
    let want: Vec<u64> = [case0, case1, case2].iter().map(|v| BASE + *v as u64).collect();
    assert_eq!(d.cfg.switches[0].targets, want);
}

#[test]
fn signed_byte_index_is_sized_by_contents_and_flagged() {
    let (case0, case1, case2) = (0x1017u32, 0x101du32, 0x1023u32);
    let table: Vec<u8> = [case0, case1, case2, 0xffff_ffff]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let bin = image(&[(TEXT, SWITCH_BYTE_INDEX)], &table, &[]);
    let f = function(&bin, TEXT);
    let d = decompile_function(&bin, &f, &Resolver::none());
    assert_eq!(d.cfg.switches.len(), 1, "{}", d.structured_c);
    assert!(d.cfg.switches[0].inferred);
    assert_eq!(d.cfg.switches[0].targets.len(), 3);
    assert_has(&d.structured_c, "// redec: jump table at");
}

#[test]
fn image_base_register_set_far_away_is_recognized() {
    let (case0, case1, case2) = (0x1013u32, 0x1019u32, 0x101fu32);
    let table: Vec<u8> = [case0, case1, case2]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let bin = image(&[(TEXT, SWITCH_FAR_BASE)], &table, &[]);
    let f = function(&bin, TEXT);
    let d = decompile_function(&bin, &f, &Resolver::none());
    assert_eq!(d.cfg.switches.len(), 1, "{}", d.structured_c);
    assert!(!d.cfg.switches[0].inferred);
    let want: Vec<u64> = [case0, case1, case2].iter().map(|v| BASE + *v as u64).collect();
    assert_eq!(d.cfg.switches[0].targets, want);
}

#[test]
fn jump_table_without_a_bound_is_not_fabricated() {
    let table = 0x1000u32.to_le_bytes().repeat(8);
    let bin = image(&[(TEXT, SWITCH_UNBOUNDED)], &table, &[]);
    let f = function(&bin, TEXT);
    let d = decompile_function(&bin, &f, &Resolver::none());
    assert!(d.cfg.switches.is_empty());
    assert!(
        d.limitations.iter().any(|l| l.contains("unresolved indirect jump")),
        "{:?}",
        d.limitations
    );
    assert_has(&d.structured_c, "// redec: unresolved indirect jump");
}

#[test]
fn stack_slots_and_stack_arguments_are_recovered() {
    let c = decompile(STACK_ARGS).structured_c;
    assert_has(&c, "sub_140001800(1, 2, 3, 4, 5, &var_18)");
    assert_lacks(&c, "rsp");
    assert_lacks(&c, "rbx");
}

#[test]
fn chained_chunk_belongs_to_its_root() {
    let tail = TEXT + 0x100;
    let bin = image(
        &[(TEXT, CHUNK_ROOT), (tail, CHUNK_TAIL)],
        &[],
        &[(tail, TEXT)],
    );
    let funcs = discover(&bin, None);
    assert_eq!(funcs.len(), 1);
    assert!(funcs[0].contains(tail));
    let d = decompile_function(&bin, &funcs[0], &Resolver::none());
    assert_has(&d.structured_c, "sub_140001800(9)");
}

#[test]
fn compare_keeps_its_original_operand() {
    let c = decompile(FLAGS_STALE).structured_c;
    assert_has(&c, "cmp_rcx = rcx;");
    assert_has(&c, "(cmp_rcx == 5)");
    assert_lacks(&c, "(rcx == 5)");
    assert_lacks(&c, "(rdx == 5)");
}

#[test]
fn nested_loop_exit_places_every_block() {
    let d = decompile(NESTED_LOOP_EXIT);
    assert!(d.limitations.is_empty(), "{:?}", d.limitations);
    assert_has(&d.structured_c, "return 0;");
}
