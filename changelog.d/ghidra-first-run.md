---
group: Fixed
---
Module `ghidra`: the fixes of its first run on a guest. It installs JDK 25, which Ghidra 12.2 requires (with 21 every analysis failed while the health check passed); install and health now ask Ghidra's own launcher whether it accepts the JDK and compile the export script against the installed release (its string listing used a call Ghidra 12.2 no longer has). The run that a delivery starts waits for the file to settle, so a file is analysed within seconds and not at the next 15-minute sweep. The delivery account joins the group sshd admits (`ghidra_delivery_ssh_group`), and module `assemblyline` sends the sidecar before the file, readable by the inbox's group.
