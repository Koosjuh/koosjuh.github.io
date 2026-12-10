---
title: "Defender Decoded: Virtual machines and virtual machine scale sets should have encryption at host enabled"
date: 2026-12-09
hero: "/images/posts/encryption-at-host.png"
description: "Understand Azure VM disk encryption, the difference between SSE, ADE and Encryption at host, and how to validate and remediate Defender for Cloud recommendations."
summary: "A practical guide to verifying Azure VM encryption with Resource Graph, preparing for ADE retirement and safely enabling Encryption at host on Windows, Linux and virtual machine scale sets."
categories:
  - "Microsoft Azure"
  - "Microsoft Defender for Cloud"
tags:
  - "Microsoft Defender for Cloud"
  - "Defender Decoded"
  - "Azure Virtual Machines"
  - "Encryption at Host"
  - "Azure Disk Encryption"
  - "KQL"
draft: true
toc: true
menu:
  sidebar:
    name: "Encryption at Host"
    identifier: "defender-decoded-encryption-at-host"
    parent: "azure"
    weight: 20
---


## TL;DR

Azure managed disks are already encrypted at rest. Encryption at host extends protection to the compute host, including disk caches, temporary disks and the disk data path to Azure Storage.

| Recommendation | What it checks | How to verify |
| --- | --- | --- |
| Virtual machines and virtual machine scale sets should have encryption at host enabled | Encryption at host specifically | VM: `properties.securityProfile.encryptionAtHost`. Scale set: `properties.virtualMachineProfile.securityProfile.encryptionAtHost`. See Queries 1 and 3. |
| Windows virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Host encryption or ADE covering the required Windows volumes | Check host encryption (Query 1), ADE disk metadata (Query 4) and the BitLocker/ADE status inside Windows if needed. |
| Linux virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Host encryption or ADE covering the required Linux volumes | Check host encryption (Query 1), ADE disk metadata (Query 4) and the dm-crypt/ADE status inside Linux if needed. |

Use Query 2 to retrieve the Defender for Cloud assessments and compare them with the resource configuration. SSE with PMK or CMK alone does not satisfy these recommendations.

**My recommendation:** Enable Encryption at host on new, supported standard VMs. For existing VMs, check compatibility and plan for downtime or replacement. If a VM uses or has previously used ADE, follow the migration guidance instead. ADE retires on **15 September 2028**.

## My Azure disks are already encrypted. Why am I getting this recommendation?

During an Azure security assessment, I came across an interesting discussion. The environment had multiple Azure virtual machines, and the customer was under the impression that Encryption at host was already enabled.

Looking at the Azure portal, I can understand why. A managed disk can show **SSE with PMK** even when Encryption at host is disabled.

So, is Defender for Cloud wrong? Is the virtual machine actually encrypted? And if it is, what is the benefit of enabling another encryption setting?

The answer depends on where Azure encrypts the data and what that encryption protects.

## Understanding the recommendation

The host-specific recommendation checks whether Encryption at host is enabled. The Windows and Linux recommendations accept either Encryption at host or Azure Disk Encryption (ADE).

| Recommendation | Encryption at host | ADE |
| --- | --- | --- |
| Virtual machines and virtual machine scale sets should have encryption at host enabled | Satisfies | Does not satisfy |
| Windows virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Satisfies | Satisfies |
| Linux virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Satisfies | Satisfies |

ADE must cover the required disks to satisfy the Windows and Linux recommendations.

The Windows and Linux assessments depend on Azure Machine Configuration. If an assessment is missing, verify that the assessment prerequisites are in place before concluding that the VM is compliant.

Microsoft documentation: [Managed disk encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview), [Compute recommendations](https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-compute) and [Machine Configuration prerequisites](https://learn.microsoft.com/en-us/azure/governance/machine-configuration/overview/02-setup-prerequisites).

## Understanding Azure VM encryption

### Server-Side Encryption (SSE)

Azure managed OS and data disks are encrypted at rest by default. With SSE alone, encryption takes place in the storage infrastructure.

There are three managed-disk key configurations:

- **Platform-managed keys (PMK):** Microsoft manages the keys. This is the default.
- **Customer-managed keys (CMK):** You control the keys through a Disk Encryption Set (DES) linked to Azure Key Vault or Managed HSM.
- **Double encryption at rest:** Two encryption layers using a platform-managed key and a customer-managed key.

Key management determines who controls the keys. Encryption at host determines where encryption starts. CMK and double encryption at rest do not automatically enable host encryption.

### Guest encryption and Azure Disk Encryption (ADE)

The guest is the operating system installed inside the VM. Guest encryption encrypts volumes inside Windows or Linux, before disk writes leave the VM. Reads are decrypted inside the guest.

ADE uses BitLocker on Windows and dm-crypt on Linux to encrypt volumes inside the guest operating system. Azure Key Vault manages the associated encryption secrets and optional key encryption keys (KEKs). This uses guest CPU resources.

On Windows, ADE activates native BitLocker encryption. Encryption at host does not. Consequently, an Azure VM can satisfy the Defender for Cloud host encryption recommendation while still being flagged for inactive BitLocker by Defender for Endpoint.

| Encryption configuration | Activates BitLocker | Resolves host encryption finding |
| --- | --- | --- |
| SSE with PMK | No | No |
| SSE with CMK | No | No |
| Encryption at host | No | Yes |
| Azure Disk Encryption (Windows) | Yes | No |
| Manually enabled BitLocker | Yes | No |

The table shows what each configuration achieves on its own. Manually configured BitLocker or dm-crypt does not establish that ADE or Encryption at host is enabled.

ADE and Encryption at host cannot be combined as supported Azure encryption features on the same VM.

**I would not introduce ADE solely to resolve the MDE BitLocker recommendation**, given its approaching retirement in September 2028.

Microsoft documentation: [Azure Disk Encryption for Windows VMs](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/disk-encryption-overview) and [Encryption at host restrictions](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli).

### Encryption at host

Encryption takes place on the Azure compute host, outside the guest, rather than at the storage service. It covers the host's local disk data and the disk payload sent to Azure Storage. This is not an additional independent SSE encryption pass. Microsoft states that it does not use guest CPU resources or impact VM performance.

Temporary disks and ephemeral OS disks use PMK. Persistent OS and data disk caches use the key type configured for their respective managed disks. You do not need a customer Key Vault or DES to enable host encryption with PMK.

### Confidential disk encryption

Supported Confidential VMs can bind access to protected OS disk keys to the VM's trusted execution environment via its TPM. Confidential temporary disk encryption is also available on supported configurations as an opt-in feature.

This provides a different trust boundary from standard Encryption at host. Host encryption can still be used for other disks on a Confidential VM. Evaluate the actual coverage rather than treating Confidential VMs as a blanket replacement for host encryption.

Microsoft documentation: [Managed disk encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview), [Server-side encryption and Encryption at host](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption).

## What does Encryption at host protect?

![Azure VM encryption data flow: SSE with platform-managed and customer-managed keys, Azure Disk Encryption, and Encryption at host](/images/posts/azure-vm-encryption-data-flow.png)

The infographic follows a disk write from the guest to the host and Azure Storage. Green represents data covered by the illustrated encryption mechanism; amber represents locations outside that mechanism's coverage.

| Protection | SSE alone | Encryption at host | ADE |
| --- | --- | --- | --- |
| Persistent OS and data disks at rest | Yes | Yes | Encrypted volumes |
| Disk caches | No | Yes | Encrypted volume data |
| Temporary disks | No* | Yes | Supported configurations |
| Encrypted disk payload between compute and storage | No | Yes | Encrypted volume data |
| Encryption inside the guest | No | No | Yes |
| Guest CPU used for encryption | No | No | Yes |

* Azure VM series from v5 onward already provide at-rest encryption for temporary and ephemeral OS disks. Some VM sizes have no temporary disk. Neither fact proves that Encryption at host is enabled.

The absence of host encryption does not prove that the underlying Azure network is unsecured. It means the host encryption feature is not protecting the disk payload before it reaches storage.

## What is the actual security risk?

The additional protection is primarily about preventing exposure of disk data on host-local storage and along the compute-to-storage data path. Consider residual data on a temporary disk or cached disk contents that would otherwise lack this protection.

It does not protect against ransomware, a compromised guest administrator, application-level data theft or plaintext VM memory exposure. It does not stop someone with sufficient Azure permissions from accessing disk data through authorized attachment, snapshot or export operations. Nor is it an independent security boundary against a fully compromised compute host.

The risk differs per workload:

| Example | What changes the risk? |
| --- | --- |
| Older SQL Server VM with local temporary storage, disk caching and sensitive data | More potentially exposed storage locations, depending on the configuration. |
| Newer stateless web server without a temporary disk or disk caching | Fewer potentially exposed storage locations, but the host-to-storage disk data path still matters. |

Both can trigger the same recommendation. That does not mean they have the same exposure, or that either has been compromised. Check the VM size, disk types, cache settings, data sensitivity and existing controls before prioritizing the finding.

If the threat is unauthorized disk access through Azure management operations, review access to disk attachment, snapshots, exports and encryption keys separately.

## Why would you not enable Encryption at host?

For new supported standard VMs, I see little reason not to enable it. For existing VMs, there are several legitimate reasons to defer the change or evaluate a different architecture.

| Reason | What it means |
| --- | --- |
| Unsupported VM size or incompatible disks | Resize, replace disks or choose another supported configuration. |
| Current or past ADE use | Direct enablement is unsupported. Migrate to new compatible disks and VMs. |
| Business-critical workload without sufficient redundancy | Plan downtime or add capacity before making the change. |
| Confidential computing requirements | Evaluate the confidential disk encryption coverage and use host encryption where needed. |
| Lower incremental security benefit | Prioritize higher-risk workloads first based on storage configuration and data sensitivity. |

SSE, CMK, Trusted Launch and concerns about guest CPU overhead are not reasons on their own to skip host encryption. Lower risk can justify a lower remediation priority, but it does not resolve the host-specific finding.

## How do we verify the configuration?

### Method 1: Azure portal

Open the VM in the [Azure portal](https://portal.azure.com/).

- Under **Settings > Disks**, check the OS and data disk encryption column. SSE with PMK, SSE with CMK and ADE refer to different configurations.
- Under **Overview > Properties > Disks**, check **Encryption at host** and **Azure disk encryption**.
- Open **JSON View** and check `properties.securityProfile.encryptionAtHost` directly.

For example, the following simplified VM JSON shows host encryption enabled:

```json
{
  "properties": {
    "securityProfile": {
      "encryptionAtHost": true,
      "securityType": "TrustedLaunch"
    }
  }
}
```

The documented default is disabled if `encryptionAtHost` is absent or false. Trusted Launch does not change this.

For ADE, open the JSON View of the **managed disk resource** itself (`Microsoft.Compute/disks`) and check `properties.encryptionSettingsCollection`:

```json
{
  "properties": {
    "encryptionSettingsCollection": {
      "enabled": true,
      "encryptionSettingsVersion": "1.1",
      "encryptionSettings": [
        {
          "diskEncryptionKey": {
            "secretUrl": "https://example.vault.azure.net/secrets/<secret>/<version>"
          }
        }
      ]
    }
  }
}
```

This example omits unrelated properties. The collection can also contain a `keyEncryptionKey` reference when a KEK is used. Do not rely on `properties.storageProfile.osDisk.encryptionSettings` in the VM model; legacy metadata may be present, but not every ADE configuration populates it.

Microsoft documentation: [VM SecurityProfile](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update#securityprofile) and [Managed disk EncryptionSettingsCollection](https://learn.microsoft.com/en-us/rest/api/compute/disks/get#encryptionsettingscollection).

### Method 2: Azure Resource Graph (KQL)

Open **Resource Graph Explorer** in the Azure portal, select the subscriptions you want to assess and run the queries below. They use Azure Resource Graph tables, not Sentinel Logs or Defender XDR Advanced Hunting.

#### Query 1: Check all Windows and Linux Azure VMs

```kusto
Resources
| where type =~ "microsoft.compute/virtualmachines"
| extend
    EncryptionAtHost = tobool(properties.securityProfile.encryptionAtHost),
    SecurityType = tostring(properties.securityProfile.securityType),
    VMSize = tostring(properties.hardwareProfile.vmSize),
    OSType = tostring(properties.storageProfile.osDisk.osType),
    OSCache = tostring(properties.storageProfile.osDisk.caching),
    EphemeralOSDisk = tostring(properties.storageProfile.osDisk.diffDiskSettings.option),
    DataDiskCount = array_length(properties.storageProfile.dataDisks),
    DataDisks = properties.storageProfile.dataDisks
| extend EncryptionStatus = case(
    isnull(EncryptionAtHost), "Not configured",
    EncryptionAtHost == true, "Enabled",
    "Disabled"
)
| project
    VMName = name,
    subscriptionId,
    resourceGroup,
    location,
    OSType,
    VMSize,
    EncryptionStatus,
    EncryptionAtHost,
    SecurityType,
    OSCache,
    EphemeralOSDisk,
    DataDiskCount,
    DataDisks,
    id
| order by EncryptionStatus asc, VMName asc
```

The query uses `tobool()`. Boolean results can be displayed as `true` or `1`, and `false` or `0`. A null value may appear blank. The same applies to other Boolean columns in these queries.

| EncryptionAtHost | EncryptionStatus | Interpretation |
| --- | --- | --- |
| `true` / `1` | Enabled | Encryption at host is enabled. |
| `false` / `0` | Disabled | Encryption at host is explicitly disabled. |
| `null` / blank | Not configured | The property is absent or unavailable. Confirm via the Compute API if unexpected; the documented default is disabled. |

Microsoft documentation: [Kusto Boolean data type](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/bool) and [tobool()](https://learn.microsoft.com/en-us/kusto/query/tobool-function).

The `OSCache` and `DataDisks` columns help identify local caching. `ReadOnly` or `ReadWrite` indicates caching; `None` for the OS disk does not rule out data-disk caching or temporary storage. Review the VM SKU for local temporary disk availability.

To focus on affected VMs, append:

```kusto
| where EncryptionStatus != "Enabled"
```

To check a specific VM, instead append `| where VMName =~ "vm-example-01"`. Include the subscription or resource ID if names are duplicated.

#### Query 2: Check Defender for Cloud assessments

```kusto
SecurityResources
| where type =~ "microsoft.security/assessments"
| extend
    Recommendation = tostring(properties.displayName),
    AssessmentStatus = tostring(properties.status.code),
    StatusCause = tostring(properties.status.cause),
    ResourceId = coalesce(
        tostring(properties.resourceDetails.id),
        tostring(split(tolower(id), "/providers/microsoft.security/assessments/")[0])
    )
| where Recommendation contains "encryption at host"
    or Recommendation contains "EncryptionAtHost"
| project
    Recommendation,
    AssessmentStatus,
    StatusCause,
    ResourceId,
    subscriptionId,
    AssessmentId = name,
    AssessmentResourceId = id
| order by AssessmentStatus asc
```

Compare the assessment with the resource configuration. A missing result is not proof of compliance; check the assessment scope and prerequisites. If the host-specific finding is surfaced only through Azure Policy, use Queries 1 and 3 to verify the resource configuration directly.

#### Query 3: Check virtual machine scale set models

```kusto
Resources
| where type =~ "microsoft.compute/virtualmachinescalesets"
| extend
    EncryptionAtHost = tobool(properties.virtualMachineProfile.securityProfile.encryptionAtHost),
    OrchestrationMode = tostring(properties.orchestrationMode),
    UpgradeMode = tostring(properties.upgradePolicy.mode)
| extend EncryptionStatus = case(
    isnull(EncryptionAtHost), "Not configured",
    EncryptionAtHost == true, "Enabled",
    "Disabled"
)
| project
    ScaleSetName = name,
    subscriptionId,
    resourceGroup,
    location,
    VMSize = tostring(sku.name),
    Capacity = toint(sku.capacity),
    OrchestrationMode,
    UpgradeMode,
    EncryptionStatus,
    EncryptionAtHost,
    id
| order by EncryptionStatus asc, ScaleSetName asc
```

This evaluates the scale set model, not the encryption status of every instance. For Flexible orchestration, check the individual VMs with Query 1. For Uniform orchestration, use Azure CLI to inspect the individual VMSS instances:

```bash
az vmss list-instances --subscription "<subscription-id>" \
  --resource-group "<resource-group>" --name "<scale-set-name>" \
  --query "[].{Instance:instanceId,HostEncryption:securityProfile.encryptionAtHost,LatestModel:latestModelApplied}" \
  --output json
```

A true instance setting is the expected configuration. If the property is missing, retrieve that instance directly and verify the Compute API response. `LatestModel` tells you whether the current scale set model has been applied; it does not independently prove host encryption is active.

Microsoft documentation: [Azure CLI VMSS instance listing](https://learn.microsoft.com/en-us/cli/azure/vmss#az-vmss-list-instances).

A model update alone does not prove existing instances are encrypted. Confirm that the required instance update and deallocation/reallocation or replacement have taken place.

#### Query 4: Validate managed disk encryption and ADE metadata

```kusto
Resources
| where type =~ "microsoft.compute/disks"
| extend
    ADEEnabled = tobool(properties.encryptionSettingsCollection.enabled),
    ADEVersion = tostring(properties.encryptionSettingsCollection.encryptionSettingsVersion),
    ADESettings = properties.encryptionSettingsCollection.encryptionSettings
| mv-expand ADESetting = iff(
    coalesce(array_length(ADESettings), 0) == 0,
    dynamic([null]),
    ADESettings
) limit 2000
| summarize
    SecretReferences = countif(isnotempty(tostring(ADESetting.diskEncryptionKey.secretUrl))),
    KEKReferences = countif(isnotempty(tostring(ADESetting.keyEncryptionKey.keyUrl)))
    by DiskName = name,
       subscriptionId,
       resourceGroup,
       location,
       ADEEnabled,
       ADEVersion,
       EncryptionType = tostring(properties.encryption.type),
       ManagedBy = managedBy,
       id
| extend
    ADEStatus = case(
        ADEEnabled == true, "Enabled",
        ADEEnabled == false, "Disabled",
        "Not configured"
    ),
    ADESecretPresent = SecretReferences > 0,
    ADEKEKPresent = KEKReferences > 0
| project-away SecretReferences, KEKReferences
| order by ADEStatus asc, DiskName asc
```

The query returns one row per managed disk, including disks without ADE metadata. It checks for secret and KEK references across the encryption settings without returning their actual URLs or secret values.

| Column | What it tells you |
| --- | --- |
| `DiskName` | Name of the managed disk. |
| `subscriptionId`, `resourceGroup`, `location` | Subscription, resource group and Azure region of the disk. |
| `ADEStatus` | Enabled, Disabled or Not configured, based on the ADE metadata. |
| `ADEEnabled` | `1` / `true`: marked enabled. `0` / `false`: explicitly disabled. Blank / null: the property is missing or unavailable. |
| `ADEVersion` | `1.0`: legacy ADE using a Microsoft Entra application. `1.1`: newer ADE configuration without the legacy application requirement. Blank: no version reported. |
| `ADESecretPresent` | Whether at least one ADE encryption setting references a Key Vault secret. On Windows this refers to the BitLocker external encryption key (BEK), or its wrapped form; on Linux it refers to the dm-crypt unlock material. |
| `ADEKEKPresent` | Whether at least one ADE encryption setting references an optional key encryption key (KEK) used to wrap the encryption secret. A missing KEK is not a misconfiguration by itself. |
| `EncryptionType` | Managed-disk encryption at rest: PMK, CMK or double encryption. This is separate from ADE. A missing value does not mean SSE is disabled. |
| `ManagedBy` | Resource ID of the associated VM, when reported. It can be blank for unattached disks. |
| `id` | Full Azure resource ID of the managed disk. |

Boolean columns may be displayed as `1` or `0` instead of `true` or `false`. ADE version `1.1` is the newer ADE implementation, not a replacement for ADE. Both versions are affected by the September 2028 retirement.

A secret or KEK reference does not prove that the key is accessible or that the volume is currently encrypted. An enabled flag can reflect active or leftover ADE metadata; a disabled or missing flag does not rule out previous ADE use.

Removing an ADE extension without first decrypting the disks leaves the disks encrypted. Conversely, properly disabling ADE can clear the enabled flag while the VM remains ineligible for direct host encryption because of its ADE history.

Disks previously encrypted with ADE retain a Unified Data Encryption (UDE) flag even after decryption. Snapshots and disks created with the standard Copy method retain this flag, which is why disabling ADE alone does not make the disk compatible with Encryption at host. Microsoft's [migration guidance](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-migrate) describes how to create new disks without inheriting this metadata.

Check the ADE extension, actual volume encryption state and deployment/change history before deciding whether a VM is eligible. Query 4 provides evidence of current or leftover metadata, not a lifetime audit log.

##### Checking for previous ADE use

The UDE flag is not documented as a directly queryable property in the managed disk API. To identify possible residual ADE metadata, append this filter to Query 4:

```kusto
| where ADEStatus != "Enabled"
| where ADEVersion in ("1.0", "1.1")
    or ADESecretPresent == true
    or ADEKEKPresent == true
```

Alternatively, check whether a disk was marked ADE-enabled in Azure Resource Graph change history:

```kusto
resourcechanges
| where tostring(properties.targetResourceType) =~ "microsoft.compute/disks"
| extend
    ChangeTime = todatetime(properties.changeAttributes.timestamp),
    DiskId = tostring(properties.targetResourceId),
    ADEChange = properties.changes["properties.encryptionSettingsCollection.enabled"]
| where ChangeTime > ago(14d)
| extend
    PreviousADE = tostring(ADEChange.previousValue),
    NewADE = tostring(ADEChange.newValue)
| where PreviousADE in~ ("true", "1") or NewADE in~ ("true", "1")
| project ChangeTime, DiskId, PreviousADE, NewADE
| order by ChangeTime desc
```

`PreviousADE` and `NewADE` show the recorded ADE setting before and after the change. This query only covers the last 14 days and changes recorded for this specific property. Neither query confirms that guest encryption completed or that the UDE flag is absent. An empty result does not establish a clean ADE history.

Microsoft documentation: [Resource Graph change history](https://learn.microsoft.com/en-us/azure/governance/resource-graph/changes/get-resource-changes) and [Resource Graph overview](https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview).

For an individual VM, check the reported ADE status via Azure CLI:

```bash
az vm encryption show --subscription "<subscription-id>" \
  --resource-group "<resource-group>" --name "<vm-name>"
```

If the resource metadata and extension status disagree, verify the volumes inside the guest. On Windows, use `Get-BitLockerVolume` to inspect protection and encryption status. On Linux, use `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS` to identify encrypted devices and `cryptsetup status <mapping>` for the active mapping. These guest checks establish the volume's encryption state, not whether Azure ADE originally configured it.

Microsoft documentation: [Resource Graph Explorer](https://learn.microsoft.com/en-us/azure/governance/resource-graph/first-query-portal), [Defender for Cloud Resource Graph queries](https://learn.microsoft.com/en-us/azure/defender-for-cloud/resource-graph-samples), [Disk REST API](https://learn.microsoft.com/en-us/rest/api/compute/disks/get#encryptionsettingscollection) and [ADE Key Vault and KEK configuration](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disk-encryption-key-vault).

## Azure Disk Encryption is being retired

ADE retires on **15 September 2028**. Microsoft warns that ADE-enabled workloads can continue running after retirement, but their encrypted disks will fail to unlock after a subsequent VM reboot.

This is an availability and recovery risk, not just a security finding. I would prioritize migrating existing ADE workloads over enabling host encryption on lower-risk VMs, and would not deploy ADE today simply to satisfy the Windows or Linux recommendation.

Migration requires creating new compatible disks and VMs. In-place conversion is not supported, even if ADE was previously disabled. Linux VMs with ADE-encrypted OS disks have a separate migration path because ADE does not support decrypting them in place.

Include ADE-dependent backups, recovery tests and encryption keys in the migration plan. Removing the extension or deleting Key Vault keys is not migration.

Microsoft documentation: [ADE retirement and migration guidance](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-migrate), [Windows ADE](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/disk-encryption-windows) and [Linux ADE](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disk-encryption-linux).

## What is the impact of enabling Encryption at host?

For a supported existing VM with a persistent OS disk and without ADE history, the change consists of deallocating the VM, setting `securityProfile.encryptionAtHost` to `true` and starting it again. A guest reboot is not enough. For VMs or scale sets with ADE history, use the migration process instead.

What needs to be accounted for depends on the environment:

| Consideration | What to check and the impact |
| --- | --- |
| Subscription prerequisites | Register the `Microsoft.Compute/EncryptionAtHost` feature and confirm its registration before use. Verify permissions to update, stop and start the resource. |
| VM size and region | Check `EncryptionAtHostSupported` for the specific VM SKU, region and subscription. An incompatible size may require resizing. |
| Previous ADE use | Check Query 4 and historical evidence. Direct enablement is unsupported even after ADE has been disabled. |
| Disk compatibility | Ultra Disk and Premium SSD v2 with 512e sectors created before 13 May 2023 need a new disk created from a snapshot. |
| Service availability | Deallocation interrupts the workload. Check redundancy, dependencies and the maintenance window. |
| Temporary disks | Data may be lost during deallocation. |
| Ephemeral OS disks | The standard stop-deallocate-start procedure is unsupported. Assess replacement or reprovisioning instead. |
| Azure capacity and networking | The VM may fail to reallocate. Check capacity, placement, dynamic IPs, DNS and connectivity. |
| Backups and recovery | Confirm the workload can be recovered, including its data and dependent services. |
| Key management | Retain PMK unless CMK is required. With CMK, verify the DES, key availability and access. |
| Scale sets | Update the model and arrange the instance rollout for the orchestration mode. Existing instances with persistent OS disks need deallocation and reallocation after the appropriate model update, or replacement. For ephemeral OS disks, plan replacement or reprovisioning. Maintain sufficient healthy capacity. |

This is particularly relevant to Azure Virtual Desktop and stateless VMSS workloads using ephemeral OS disks.

For a server running several business-critical services, the important question is not whether the setting is easy to change. It is whether those services can tolerate the VM being unavailable and whether we can recover if reallocation fails.

After the change, verify host encryption in the VM or instance resource model, confirm that application and network services work, and recheck the assessment after it refreshes. If deployment templates manage the VM, update the source configuration as well. If the change fails after deallocation, the VM can remain offline; disabling host encryption again also requires deallocation and does not guarantee capacity for a restart.

Microsoft documentation: [Encryption at host prerequisites and supported sizes](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli), [Azure allocation failures](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/allocation-failure), [Scale set upgrades](https://learn.microsoft.com/en-us/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-upgrade-scale-set) and [Azure managed disk overview](https://learn.microsoft.com/en-us/azure/virtual-machines/managed-disks-overview) and [Ephemeral OS disk limitations](https://learn.microsoft.com/en-us/azure/virtual-machines/ephemeral-os-disks).

## Conclusion

Defender for Cloud is not telling you that the managed disk is stored unencrypted. It is identifying missing protection outside the Azure storage service.

For most standard Azure VMs, I recommend Encryption at host with the existing managed-disk key configuration. CMK is a separate key-management decision, while guest and confidential encryption address different trust boundaries.

Do not treat every noncompliant VM as having the same risk. Verify the configuration, understand the additional exposure, and work with the workload owners to plan remediation. Prioritize existing ADE migrations before retirement.
