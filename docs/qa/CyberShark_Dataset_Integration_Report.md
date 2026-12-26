# CyberShark Defense — Dataset Hub & Telemetry Source Integration Report

**Adapter Implementation:** [dataset_hub.py](file:///d:/OneDrive/Desktop/Capstone%20Project/backend/engine/dataset_hub.py)  
**Database Registry:** `DatasetRegistryModel` (`backend/database/models.py`)  
**Policy:** Zero synthetic download statistics; unsupported/gated external corpora record explicit access restrictions and expose bounded local parsers when staged by the operator.

---

## 1. Per-Dataset Verification Matrix (Wave 2 Updated)

| Dataset Key | Actual Source URL | Download Status | Record Count | Size on Disk | Version | License Status | Field Mapping (`Source -> CyberShark`) | Label Distribution | Training Eligible | Eval Eligible |
|---|---|---|---|---|---|---|---|---|---|---|
| **`OTRF_SECURITY`** | `https://github.com/OTRF/Security-Datasets` (`23` atomic Windows + Linux ZIPs across 8 tactics) | **`VERIFIED_LOCAL`** (downloaded live HTTP) | **`21,277`** (expanded from `7,960`) | **`2,967,768 B`** (`2.83 MB` across 23 ZIPs in `data/datasets/otrf/`) | `atomic-multi-tactic-master` | `Apache-2.0` | `Hostname->host`, `TargetUserName->user`, `IpAddress->sourceIp`, `EventID->eventCode`, `Image->process`, `CommandLine->process_cmd`, `Channel->source` | **`15,130 benign / 6,147 malicious`** | **Yes** | **Yes** |
| **`SPLUNK_BOTS`** | `https://github.com/splunk/botsv1` (`botsv1content.zip` official Q&A key + `botsdataset.s3.amazonaws.com/botsv1/json-by-sourcetype/` `.json.gz` feeds) | **`VERIFIED_LOCAL`** (downloaded live HTTP; `6.1 GB` full pre-indexed `.tgz` still skipped) | **`37,174` synced raw** (`29,174` Experiment A holdout; `18,027` deduplicated Experiment B time/sourcetype holdout) | **`10,727,974 B`** (`10.23 MB` in `data/datasets/bots/`) | `botsv1-json-sourcetypes` | `Splunk BOTS Open Research / Apache-2.0 tooling` | `host/ComputerName->host`, `c_ip/srcip->sourceIp`, `EventCode/sc_status->eventCode`, `cs_uri_stem/key_path/msg->process_cmd`, `sourcetype->source` | Synced `29,388 benign / 7,786 malicious`; Exp A split `23,388 / 5,786`; Exp B dedup unseen `18,000 / 27` | **Yes** |
| **`MICROSOFT_GUIDE`** | `https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction` | **`AUTH_REQUIRED_KAGGLE`** | `0` (`local CSV parser ready`) | `0 B` | `GUIDE-v1 (Kaggle account/API key required)` | `CC0-1.0 / Microsoft Open Research` | `DeviceName->host`, `AccountName->user`, `IpAddress->sourceIp`, `DetectorId->eventCode`, `Category->source`, `IncidentGrade->label` | `{}` (blocked by Kaggle API authentication) | **No** | **No** |
| **`LANL_CYBER`** | `https://csr.lanl.gov/data/cyber1/` | **`GATED_PORTAL_TERMS`** | `0` (`auth.txt`/`redteam.txt` parser ready`) | `0 B` | `cyber1 (/data-fence/ portal terms + 12 GB compressed)` | `Los Alamos Unrestricted Public Release (Attribution)` | `src_computer->host`, `src_user->user`, `auth_type->source`, `success_or_fail->eventCode`, `redteam_match->label` | `{}` (blocked behind `/data-fence/` human portal acceptance + 12 GB) | **No** | **No** |
| **`INTERNAL_FEEDBACK`** | `internal://sqlite/triage_reviews+evaluation_samples+model_feedback` | **`VERIFIED_LOCAL`** | `0` prior to live analyst triage (`synced dynamically`) | DB-backed | `live-db-v3` | `Proprietary Tenant Internal Telemetry` | `alert_id->id`, `decision->label`, `ground_truth_label->label`, `feedback_type->label`, `reason->message` | `{}` | No (cold start) | No until `>0` rows |
| **`ORG_BASELINE`** | `internal://event_store+source_monitors` | **`VERIFIED_LOCAL`** | `3,443` hot baseline events | `13,689,202 B` (`./data/events.jsonl`) | `rolling-7d-baseline` | `Proprietary Tenant Operational Baseline` | `source->source`, `received->baselineVolume`, `expected_minutes->expectedSilenceWindow`, `event_stream->EventStore JSONL` | `{"baselineMonitors": 0, "hotRetainedEvents": 3443}` | **Yes** | **Yes** |

---

## 2. Downloaded Real Traces on Disk (`data/datasets/`)

- **OTRF Security-Datasets (`23` ZIPs in `data/datasets/otrf/`):** `auditpol_system_user_auditpolicy_modification.zip`, `cmd_bitsadmin_download_psh_script.zip`, `cmd_dumping_ntds_dit_file_ntdsutil.zip`, `cmd_lsass_memory_dumpert_syscalls.zip`, `cmd_mshta_vbscript_execute_psh.zip`, `cmd_netsh_fw_mod_open_ports.zip`, `cmd_psexec_lsa_secrets_dump.zip`, `cmd_sam_copy_esentutl.zip`, `cmd_seatbelt_group_user.zip`, `cmd_service_mod_fax.zip`, `cmd_sharpview_pcre_net.zip`, `cmd_userinitmprlogonscript_batch.zip`, `covenant_com_wsman_automation.zip`, `covenant_copy_smb_CreateRequest.zip`, `covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip`, `covenant_getdomaingroup_ldap_searchrequest_domain_admins.zip`, `empire_persistence_registry_modification_run_keys_elevated_user.zip`, `empire_schtasks_creation_standard_user.zip`, `empire_uac_shellapi_fodhelper.zip`, `psh_powershell_httplistener.zip`, `psh_python_webserver.zip`, `sh_arp_cache.zip`, `sh_binary_padding_dd.zip`.
- **Splunk BOTS v1 (`5` JSON.gz feeds + `botsv1content.zip` in `data/datasets/bots/`):** `botsv1.WinEventLog-Application.json.gz`, `botsv1.WinEventLog-System.json.gz`, `botsv1.fgt_event.json.gz`, `botsv1.iis.json.gz`, `botsv1.winregistry.json.gz`.

---

## 3. Strict Data Isolation & Deduplication Rules
- **Signature Deduplication & Overlap Audit (`ml_detector.py`):** Exact event-feature signatures seen in `train` are stripped from `val` and all `holdout` splits (`trainVsRealHoldoutSignatureOverlap == 0`, `trainVsSyntheticHoldoutSignatureOverlap == 0`), removing `3,803` duplicate val records and `7,149` duplicate OTRF holdout records in Experiment A and `4,283` val / `7,149` OTRF / `3,273` BOTS duplicates in Experiment B.
- **Tactic, Source & Time Partitioning:** In Experiment A, OTRF attack tactics in holdout never appear in training, and Splunk BOTS serves strictly as a zero-shot cross-source test set. In Experiment B, BOTS `iis` + `WinEventLog-Application` earlier windows train alongside OTRF, while later time windows + completely unseen `winregistry` Cerber/`WinEventLog-System`/`fgt_event` sourcetypes form the `18,027`-event unseen evaluation set.
