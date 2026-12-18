/* Original metadata fixture; this machine code must never run.
 * SPDX-License-Identifier: MIT OR Apache-2.0 */
.text
.balign 4
.global init_module
.type init_module,%function
init_module:
    bl original_helper
    ret
.size init_module,.-init_module
.global cleanup_module
.type cleanup_module,%function
cleanup_module:
    ret
.size cleanup_module,.-cleanup_module

.section .modinfo,"a",%progbits
#ifdef BAD_MAGIC
.asciz "vermagic=6.12.117+deb13-arm64 SMP mod_unload modversions aarch64"
#else
.asciz "vermagic=6.12.117+deb13-arm64-16k SMP mod_unload modversions aarch64"
#endif
.section __versions,"a",%progbits
.balign 8
.quad 0x1234
.asciz "original_helper"
.zero 40
.quad 0x9876
.asciz "module_layout"
.zero 42

.section .gnu.linkonce.this_module,"aw",%progbits
.balign 64
.global __this_module
.type __this_module,%object
__this_module:
#ifdef BAD_LAYOUT
.zero 320
#else
.zero 312
#endif
.quad init_module
#ifdef BAD_LAYOUT
.zero 864
#else
.zero 872
#endif
.quad cleanup_module
.zero 80
.size __this_module,.-__this_module

#ifdef UNSUPPORTED
.section .altinstructions,"a",%progbits
.byte 1
.section __jump_table,"aw",%progbits
.byte 1
.section __param,"a",%progbits
.byte 1
#endif
