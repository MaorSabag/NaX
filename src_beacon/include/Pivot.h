/* beacon/include/Pivot.h
 * Pivot entry type constants for ProcessPivots output format. */

#pragma once

#define NAX_PIV_TYPE_DATA   0
#define NAX_PIV_TYPE_UNLINK 1

/* pivot link types (returned in CMD_LINK result byte) */
#define NAX_PIV_LINK_SMB    1
#define NAX_PIV_LINK_TCP    2

/* pivot transport type stored in NAX_PIVOT.Type */
#define NAX_PIV_T_SMB       0
#define NAX_PIV_T_TCP       1
