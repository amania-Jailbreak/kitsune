// SPDX-License-Identifier: MIT OR Apache-2.0
#if LEAF_VALUE == 17
int pick_left(void) { return LEAF_VALUE; }
#else
int pick_left(void) { return -1; }
int pick_right_only(void) { return LEAF_VALUE; }
#endif
