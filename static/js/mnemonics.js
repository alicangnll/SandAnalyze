/* SandAnalyze Modular Frontend — Multi-Architecture Structural Instruction & Register Decoder */
(function () {
  "use strict";

  const X86_CC = {
    e: ["ZF == 1 (equal)", "a == b"], z: ["ZF == 1 (zero)", "a == 0"],
    ne: ["ZF == 0 (not equal)", "a != b"], nz: ["ZF == 0 (non-zero)", "a != 0"],
    a: ["CF == 0 && ZF == 0 (unsigned >)", "(unsigned)a > (unsigned)b"],
    nbe: ["CF == 0 && ZF == 0 (unsigned >)", "(unsigned)a > (unsigned)b"],
    ae: ["CF == 0 (unsigned >=)", "(unsigned)a >= (unsigned)b"],
    nb: ["CF == 0 (unsigned >=)", "(unsigned)a >= (unsigned)b"],
    nc: ["CF == 0 (no carry)", "!carry"],
    b: ["CF == 1 (unsigned <)", "(unsigned)a < (unsigned)b"],
    nae: ["CF == 1 (unsigned <)", "(unsigned)a < (unsigned)b"],
    c: ["CF == 1 (carry set)", "carry"],
    be: ["CF == 1 || ZF == 1 (unsigned <=)", "(unsigned)a <= (unsigned)b"],
    na: ["CF == 1 || ZF == 1 (unsigned <=)", "(unsigned)a <= (unsigned)b"],
    g: ["ZF == 0 && SF == OF (signed >)", "a > b"],
    nle: ["ZF == 0 && SF == OF (signed >)", "a > b"],
    ge: ["SF == OF (signed >=)", "a >= b"],
    nl: ["SF == OF (signed >=)", "a >= b"],
    l: ["SF != OF (signed <)", "a < b"],
    nge: ["SF != OF (signed <)", "a < b"],
    le: ["ZF == 1 || SF != OF (signed <=)", "a <= b"],
    ng: ["ZF == 1 || SF != OF (signed <=)", "a <= b"],
    s: ["SF == 1 (sign / negative)", "a < 0"],
    ns: ["SF == 0 (non-negative)", "a >= 0"],
    o: ["OF == 1 (signed overflow)", "overflow"],
    no: ["OF == 0 (no overflow)", "!overflow"],
    p: ["PF == 1 (parity even)", "parity_even"],
    pe: ["PF == 1 (parity even)", "parity_even"],
    np: ["PF == 0 (parity odd)", "!parity_even"],
    po: ["PF == 0 (parity odd)", "!parity_even"],
  };

  const MULTI_EXTRA = {
    movzx: ["x86 / Zero-Extend", "Loads a smaller value and zero-extends it into a wider register.", "uint32_t x = (uint8_t)b;"],
    movsx: ["x86 / Sign-Extend", "Loads a smaller signed value and sign-extends it.", "int32_t x = (int8_t)b;"],
    movsxd: ["x86_64 / Sign-Extend", "Sign-extends 32-bit integer to 64-bit.", "int64_t x = (int32_t)v;"],
    cdq: ["x86 / Sign-Extend", "Sign-extends EAX into EDX:EAX before signed division (idiv).", "int64_t tmp = (int32_t)eax;"],
    cdqe: ["x86_64 / Sign-Extend", "Sign-extends EAX into RAX.", "int64_t rax = (int32_t)eax;"],
    cqo: ["x86_64 / Sign-Extend", "Sign-extends RAX into RDX:RAX before 64-bit idiv.", "__int128 tmp = (int64_t)rax;"],
    xchg: ["x86 / Atomic", "Atomically swaps two operands.", "tmp = a; a = b; b = tmp;"],
    cmpxchg: ["x86 / Atomic", "Compare-and-swap: if (acc == dst) dst = src; else acc = dst.", "__sync_bool_compare_and_swap(&dst, acc, src);"],
    bswap: ["x86 / Endian", "Reverses byte order (big-endian <-> little-endian).", "uint32_t x = __builtin_bswap32(v);"],
    bsf: ["x86 / Bitwise", "Bit Scan Forward: index of lowest set bit.", "int idx = __builtin_ctz(x);"],
    bsr: ["x86 / Bitwise", "Bit Scan Reverse: index of highest set bit.", "int idx = 31 - __builtin_clz(x);"],
    bt: ["x86 / Bitwise", "Copies bit N into Carry Flag (CF).", "bool bit = (x >> n) & 1;"],
    bts: ["x86 / Bitwise", "Tests bit N and sets it to 1.", "x |= (1u << n);"],
    btr: ["x86 / Bitwise", "Tests bit N and resets it to 0.", "x &= ~(1u << n);"],
    btc: ["x86 / Bitwise", "Tests bit N and toggles it.", "x ^= (1u << n);"],
    shl: ["x86 / Shift", "Logical shift left (multiply by 2^n).", "x <<= n;"],
    sal: ["x86 / Shift", "Arithmetic shift left (same as shl).", "x <<= n;"],
    shr: ["x86 / Shift", "Unsigned logical shift right (zero-fill).", "x = (unsigned)x >> n;"],
    sar: ["x86 / Shift", "Signed arithmetic shift right (preserves sign bit).", "x = (int)x >> n;"],
    rol: ["x86 / Rotate", "Bitwise rotate left.", "x = (x << n) | (x >> (32 - n));"],
    ror: ["x86 / Rotate", "Bitwise rotate right.", "x = (x >> n) | (x << (32 - n));"],
    imul: ["x86 / Arith", "Signed integer multiplication.", "int r = a * b;"],
    idiv: ["x86 / Arith", "Signed integer division (quotient in eax/rax, remainder in edx/rdx).", "q = a / b; r = a % b;"],
    div: ["x86 / Arith", "Unsigned integer division.", "q = (unsigned)a / b;"],
    neg: ["x86 / Arith", "Two's complement negation.", "x = -x;"],
    not: ["x86 / Bitwise", "One's complement bitwise NOT.", "x = ~x;"],
    inc: ["x86 / Arith", "Increment operand by 1.", "x++;"],
    dec: ["x86 / Arith", "Decrement operand by 1.", "x--;"],
    sbb: ["x86 / Arith", "Subtract with borrow (dst = dst - src - CF).", "dst -= (src + carry);"],
    rep: ["x86 / Prefix", "Repeats following string instruction RCX/ECX times.", "while (rcx--) { /* string op */ }"],
    repe: ["x86 / Prefix", "Repeats string op while equal (ZF == 1) and RCX > 0.", "while (rcx-- && eq) { /* cmps/scas */ }"],
    repz: ["x86 / Prefix", "Alias for REPE: repeat while ZF == 1.", "while (rcx-- && eq) { /* cmps/scas */ }"],
    repne: ["x86 / Prefix", "Repeats string op while not equal (ZF == 0) and RCX > 0.", "while (rcx-- && !eq) { /* scas/cmps */ }"],
    repnz: ["x86 / Prefix", "Alias for REPNE: repeat while ZF == 0.", "while (rcx-- && !eq) { /* scas/cmps */ }"],
    int: ["x86 / Interrupt", "Software interrupt / legacy syscall (e.g. int 0x80 Linux, int 0x13 BIOS).", "syscall(); /* int N */"],
    int3: ["x86 / Debug", "Software breakpoint trap (0xCC).", "__builtin_trap();"],
    syscall: ["x86_64 / Syscall", "Fast transition to OS kernel system call handler.", "syscall(rax, rdi, rsi, rdx);"],
    sysenter: ["x86 / Syscall", "Fast 32-bit kernel system call entry.", "syscall(eax);"],
    cpuid: ["x86 / System", "Queries CPU vendor, features, and hypervisor presence.", "__cpuid(leaf, eax, ebx, ecx, edx);"],
    rdtsc: ["x86 / Timing", "Reads CPU timestamp counter (often used for timing/anti-debug).", "uint64_t ticks = __rdtsc();"],
    endbr64: ["x86_64 / CET", "Intel CET indirect branch landing pad (valid call/jmp target).", "/* CET indirect branch target */"],
    endbr32: ["x86 / CET", "32-bit Intel CET indirect branch landing pad.", "/* CET indirect branch target */"],
    ud2: ["x86 / Trap", "Undefined instruction — intentionally raises #UD exception.", "__builtin_trap();"],
    hlt: ["x86 / System", "Halts CPU until next external interrupt.", "/* halt CPU */"],
    enter: ["x86 / Stack", "Creates stack frame (push rbp; mov rbp, rsp; sub rsp, N).", "/* function prologue */"],
    leave: ["x86 / Stack", "Tears down stack frame (mov rsp, rbp; pop rbp).", "/* epilogue */"],
    adr: ["ARM64 / Address", "Computes PC-relative address within +-1 MB.", "void *p = &label;"],
    csel: ["ARM64 / Cond Select", "Branchless select: dst = cond ? a : b.", "dst = cond ? a : b;"],
    cset: ["ARM64 / Cond Set", "Sets register to 1 if condition holds, else 0.", "dst = cond ? 1 : 0;"],
    csinc: ["ARM64 / Cond Select", "dst = cond ? a : (b + 1).", "dst = cond ? a : (b + 1);"],
    cneg: ["ARM64 / Cond Neg", "dst = cond ? -a : a.", "dst = cond ? -a : a;"],
    madd: ["ARM64 / Arith", "Multiply-Add: dst = acc + a * b.", "dst = acc + a * b;"],
    msub: ["ARM64 / Arith", "Multiply-Subtract: dst = acc - a * b.", "dst = acc - a * b;"],
    udiv: ["ARM64 / Arith", "Unsigned integer division.", "dst = (unsigned)a / b;"],
    sdiv: ["ARM64 / Arith", "Signed integer division.", "dst = a / b;"],
    ldur: ["ARM64 / Memory", "Load register with unscaled signed offset.", "x = *(int64_t *)(base + off);"],
    stur: ["ARM64 / Memory", "Store register with unscaled signed offset.", "*(int64_t *)(base + off) = x;"],
    br: ["ARM64 / Control", "Indirect branch to address in register.", "goto *reg;"],
    blr: ["ARM64 / Control", "Indirect function call via register.", "fn_ptr();"],
    tbz: ["ARM64 / Branch", "Test bit N and branch if zero.", "if (((x >> bit) & 1) == 0) goto target;"],
    tbnz: ["ARM64 / Branch", "Test bit N and branch if non-zero.", "if (((x >> bit) & 1) != 0) goto target;"],
    bti: ["ARM64 / Security", "Branch Target Identification landing pad.", "/* ARM64 BTI landing pad */"],
    addiu: ["MIPS / Arith", "Add immediate unsigned (no overflow trap).", "dst = src + imm;"],
    addu: ["MIPS / Arith", "Add unsigned (no overflow trap).", "dst = a + b;"],
    subu: ["MIPS / Arith", "Subtract unsigned (no overflow trap).", "dst = a - b;"],
    addi: ["MIPS/RISC-V/PPC", "Add immediate integer.", "dst = src + imm;"],
    addis: ["PowerPC / Address", "Add immediate shifted left by 16 bits.", "dst = src + (imm << 16);"],
    lis: ["PowerPC / Address", "Load immediate shifted left by 16 bits (high half of address).", "dst = imm << 16;"],
    li: ["MIPS/RISC-V/PPC", "Load immediate constant into register.", "dst = imm;"],
    la: ["MIPS / RISC-V", "Load address of symbol into register.", "dst = &sym;"],
    mr: ["PowerPC / Data", "Move register (alias for or dst, src, src).", "dst = src;"],
    mv: ["RISC-V / Data", "Move register (alias for addi dst, src, 0).", "dst = src;"],
    auipc: ["RISC-V / Address", "Add upper immediate to PC (forms 32-bit PC-relative base).", "dst = pc + (imm << 12);"],
    jalr: ["MIPS / RISC-V", "Jump and link register (indirect function call / return).", "fn_ptr();"],
    ecall: ["RISC-V / Syscall", "Environment call (system call into OS/supervisor).", "syscall(a7, a0, a1);"],
    ebreak: ["RISC-V / Debug", "Software breakpoint trap.", "__builtin_trap();"],
    lwz: ["PowerPC / Memory", "Load 32-bit word and zero-extend.", "uint32_t x = *(uint32_t *)(base + off);"],
    stw: ["PowerPC / Memory", "Store 32-bit word to memory.", "*(uint32_t *)(base + off) = x;"],
    stwu: ["PowerPC / Stack", "Store word and update base register (stack prologue).", "sp -= size; *sp = old_sp;"],
    mflr: ["PowerPC / Stack", "Move from Link Register (saves return address).", "reg = return_addr;"],
    mtlr: ["PowerPC / Stack", "Move to Link Register (restores return address).", "return_addr = reg;"],
    blr: ["PowerPC / Control", "Branch to Link Register (function return).", "return;"],
    bctr: ["PowerPC / Control", "Branch to Count Register (indirect jump).", "goto *ctr;"],
    bctrl: ["PowerPC / Control", "Branch to Count Register and link (indirect call).", "(*ctr)();"],
    rlwinm: ["PowerPC / Bitwise", "Rotate left word immediate then AND with mask.", "dst = rotl32(src, sh) & mask;"],
    sc: ["PowerPC / Syscall", "System Call into OS kernel.", "syscall();"],
    mfhi: ["MIPS / Arith", "Move from HI register (division remainder / high mult).", "dst = hi;"],
    mflo: ["MIPS / Arith", "Move from LO register (division quotient / low mult).", "dst = lo;"],
    slt: ["MIPS / RISC-V", "Set to 1 if signed less than, else 0.", "dst = (a < b) ? 1 : 0;"],
    sltu: ["MIPS / RISC-V", "Set to 1 if unsigned less than, else 0.", "dst = ((unsigned)a < (unsigned)b) ? 1 : 0;"],
    slti: ["MIPS / RISC-V", "Set to 1 if signed less than immediate.", "dst = (a < imm) ? 1 : 0;"],
    sltiu: ["MIPS / RISC-V", "Set to 1 if unsigned less than immediate.", "dst = ((unsigned)a < (unsigned)imm) ? 1 : 0;"],
    sll: ["MIPS / RISC-V", "Shift left logical.", "dst = a << sh;"],
    srl: ["MIPS / RISC-V", "Shift right logical (unsigned).", "dst = (unsigned)a >> sh;"],
    sra: ["MIPS / RISC-V", "Shift right arithmetic (signed).", "dst = (int)a >> sh;"],
    slli: ["RISC-V / Shift", "Shift left logical by immediate.", "dst = a << imm;"],
    srli: ["RISC-V / Shift", "Shift right logical by immediate.", "dst = (unsigned)a >> imm;"],
    srai: ["RISC-V / Shift", "Shift right arithmetic by immediate.", "dst = (int)a >> imm;"],
    lb: ["MIPS / RISC-V", "Load signed 8-bit byte.", "int8_t b = *(int8_t *)(base + off);"],
    lbu: ["MIPS / RISC-V", "Load unsigned 8-bit byte.", "uint8_t b = *(uint8_t *)(base + off);"],
    lh: ["MIPS / RISC-V", "Load signed 16-bit halfword.", "int16_t h = *(int16_t *)(base + off);"],
    lhu: ["MIPS / RISC-V", "Load unsigned 16-bit halfword.", "uint16_t h = *(uint16_t *)(base + off);"],
    ld: ["MIPS / RISC-V", "Load 64-bit doubleword.", "int64_t v = *(int64_t *)(base + off);"],
    sb: ["MIPS / RISC-V", "Store 8-bit byte.", "*(uint8_t *)(base + off) = v;"],
    sh: ["MIPS / RISC-V", "Store 16-bit halfword.", "*(uint16_t *)(base + off) = v;"],
    sd: ["MIPS / RISC-V", "Store 64-bit doubleword.", "*(uint64_t *)(base + off) = v;"],
  };

  window.SandAnalyzeDecodeMultiArchToken = function (tok, low, lookupBase) {
    const mJcc = low.match(/^j([a-z]{1,3})$/);
    if (mJcc && X86_CC[mJcc[1]]) {
      const [cDesc, cExpr] = X86_CC[mJcc[1]];
      return { tok, cat: "x86 / Cond Jump", desc: `Conditional jump if ${cDesc}.`, ex: `if (${cExpr}) {\n    goto target;\n}` };
    }
    const mCmov = low.match(/^cmov([a-z]{1,3})$/);
    if (mCmov && X86_CC[mCmov[1]]) {
      const [cDesc, cExpr] = X86_CC[mCmov[1]];
      return { tok, cat: "x86 / Cond Move", desc: `Branchless conditional move if ${cDesc}.`, ex: `dst = (${cExpr}) ? src : dst;` };
    }
    const mSet = low.match(/^set([a-z]{1,3})$/);
    if (mSet && X86_CC[mSet[1]]) {
      const [cDesc, cExpr] = X86_CC[mSet[1]];
      return { tok, cat: "x86 / Cond Set", desc: `Sets destination byte to 1 if ${cDesc}, else 0.`, ex: `uint8_t flag = (${cExpr}) ? 1 : 0;` };
    }
    const mStrOp = low.match(/^(movs|stos|lods|scas|cmps)([bwdq])$/);
    if (mStrOp) {
      const szMap = { b: "uint8_t", w: "uint16_t", d: "uint32_t", q: "uint64_t" };
      const opDesc = {
        movs: ["Copy element from [rsi] to [rdi] and advance pointers.", `*rdi++ = *rsi++; /* ${szMap[mStrOp[2]]} */`],
        stos: ["Store accumulator (al/ax/eax/rax) into [rdi] and advance rdi.", `*rdi++ = (${szMap[mStrOp[2]]})rax;`],
        lods: ["Load element from [rsi] into accumulator and advance rsi.", `rax = *(${szMap[mStrOp[2]]} *)rsi++;`],
        scas: ["Compare accumulator against [rdi] and advance rdi (used with repne for strlen).", `if (*rdi++ == (${szMap[mStrOp[2]]})rax) break;`],
        cmps: ["Compare [rsi] against [rdi] and advance both (used with repe for memcmp).", `if (*rsi++ != *rdi++) break;`],
      }[mStrOp[1]];
      return { tok, cat: "x86 / String Op", desc: opDesc[0], ex: opDesc[1] };
    }
    const mSimd = low.match(/^(v?)(p?)(mov|add|sub|mul|div|xor|and|andn|or|cmp|comi|ucomi|sqrt|max|min|shuf|unpck|cvt|broadcast|blend|perm|pack|psll|psrl|psra)([a-z0-9]*)$/);
    if (mSimd && (mSimd[1] === "v" || mSimd[2] === "p" || /(ps|pd|ss|sd|dq|dqa|dqu|aps|ups|apd|upd)$/.test(low))) {
      const isAvx = mSimd[1] === "v";
      const op = mSimd[3];
      const suf = mSimd[4] || "";
      const lane = suf.endsWith("ps") ? "packed float32" : suf.endsWith("pd") ? "packed float64" : suf.endsWith("ss") ? "scalar float32" : suf.endsWith("sd") ? "scalar float64" : "packed integer / 128-256 bit vector";
      return { tok, cat: `${isAvx ? "AVX" : "SSE"} / SIMD`, desc: `${isAvx ? "AVX" : "SSE"} vector '${op}' operation on ${lane} lanes.`, ex: `/* ${isAvx ? "AVX" : "SSE"} ${op} (${lane}) */\nvec_dst = simd_${op}(vec_a, vec_b);` };
    }
    if (low.startsWith("c.") && low.length > 2 && typeof lookupBase === "function") {
      const inner = lookupBase(low.slice(2));
      if (inner) return { tok, cat: "RISC-V / Compressed 16-bit", desc: `16-bit compressed RISC-V form of '${low.slice(2)}'. ${inner.desc}`, ex: inner.ex };
    }
    if (/^amo(swap|add|xor|and|or|min|max|minu|maxu)\.[wd]$/.test(low)) {
      const op = low.slice(3).split(".")[0];
      return { tok, cat: "RISC-V / Atomic", desc: `Atomic memory '${op}' operation (read-modify-write).`, ex: `old = __atomic_fetch_${op}(ptr, val, __ATOMIC_SEQ_CST);` };
    }
    if (low.endsWith(".") && low.length > 2 && typeof lookupBase === "function") {
      const inner = lookupBase(low.slice(0, -1));
      if (inner) return { tok, cat: `${inner.cat} (CR0)`, desc: `${inner.desc} Trailing '.' updates Condition Register CR0 based on result.`, ex: inner.ex };
    }
    if (Object.hasOwn(MULTI_EXTRA, low)) {
      const [cat, desc, ex] = MULTI_EXTRA[low];
      return { tok, cat, desc, ex };
    }
    if (/^(?:[re]?(?:[abcd]x|[sd]i|[sb]p|ip)|[abcd][hl]|r(?:[89]|1[0-5])[dwb]?)$/.test(low)) {
      return { tok, cat: "x86 / Register", desc: `x86/x86_64 general-purpose CPU register (${tok}).`, ex: `uintptr_t ${low} = 0;` };
    }
    if (/^[xyz]mm([0-9]|[12][0-9]|3[01])$/.test(low)) {
      const bits = low.startsWith("z") ? 512 : low.startsWith("y") ? 256 : 128;
      return { tok, cat: "x86 / SIMD Reg", desc: `${bits}-bit SSE/AVX vector register (${tok}).`, ex: `/* ${bits}-bit SIMD vector register */` };
    }
    if (/^(?:r(?:[0-9]|1[0-5])|[xw](?:[0-9]|[12][0-9]|30)|[xw]zr|lr|pc|fp|sp|cpsr|spsr|[vqds](?:[0-9]|[12][0-9]|3[01]))$/.test(low)) {
      return { tok, cat: "ARM / Register", desc: `ARM / ARM64 CPU register (${tok}).`, ex: `uintptr_t ${low} = 0;` };
    }
    if (/^\$(?:zero|at|v[01]|a[0-3]|t[0-9]|s[0-7]|k[01]|gp|sp|fp|ra)$/.test(low)) {
      return { tok, cat: "MIPS / Register", desc: `MIPS ABI register (${tok}).`, ex: `uint32_t reg = 0; /* ${tok} */` };
    }
    if (/^(?:cr[0-7]|ctr|xer|[csdefg]s)$/.test(low)) {
      return { tok, cat: "System / Segment Reg", desc: `Control, segment, or condition register (${tok}).`, ex: `/* ${tok} system/control register */` };
    }
    return null;
  };
})();
