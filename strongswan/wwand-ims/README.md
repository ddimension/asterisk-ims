# ext-aka and epdg-idr from wwand-ims

Copied unchanged from [ddimension/wwand-ims](https://github.com/ddimension/wwand-ims)
`src/strongswan/` at commit 19af076 (2026-11-21), so that the Debian source
package is complete. Changes belong there first; copy them here afterwards.

- `ext_aka/`: an EAP-AKA card backed by an external program (for
  asterisk-ims: `ims-netctl`, which asks ims-netd).
- `epdg_idr/`: accepts the identity an ePDG answers with although the IMS
  APN was sent as IDr (TS 24.302 7.2.2).

Built for Debian's strongSwan by `../CMakeLists.txt` (with `../sw_compat.h`:
they are written for strongSwan 6.0.7, Debian trixie has 6.0.1).
