# CyberShark Forwarder — Linux Installation Guide

- **Collector:** `LinuxSystemCollector` (`cybershark_forwarder/collectors/linux_collector.py`)
- **Supported Sources:** `journald` (`journalctl --after-cursor`), `/var/log/auth.log`, `/var/log/secure`, `/var/log/syslog`, `/var/log/audit/audit.log`, `/var/log/kern.log`.
- **Log Rotation:** `FileTailerCollector` tracks `st_ino` inode changes and file truncation, resetting offset cleanly on rotation.
- **Service Setup:** `sudo systemctl enable --now cybershark-forwarder`
