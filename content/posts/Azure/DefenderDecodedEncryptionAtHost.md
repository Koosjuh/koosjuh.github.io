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

# Defender Decoded: Virtual machines and virtual machine scale sets should have encryption at host enabled

## My Azure disks are already encrypted. Why am I getting this recommendation?

---

During an Azure security assessment, I came across an interesting discussion. The environment had X number of virtual machines, and the customer was under the impression that Encryption at host was already enabled.

Looking at the encryption options in Azure, I can understand why this can be confusing. A managed disk can show **SSE with PMK** even when Encryption at host is disabled.

So, is Defender for Cloud wrong? Is the virtual machine actually encrypted? And if it is, what is the benefit of enabling another encryption setting?

The answer depends on **where the encryption takes place and which data it protects**. Let's break it down.

## Description

In this article, I will cover three closely related recommendations and policy definitions:

- **Virtual machines and virtual machine scale sets should have encryption at host enabled**
- **Windows virtual machines should enable Azure Disk Encryption or EncryptionAtHost.**
- **Linux virtual machines should enable Azure Disk Encryption or EncryptionAtHost.**

Although all three focus on VM encryption, they do not have identical evaluation criteria.

| Recommendation | What satisfies the encryption check? |
| --- | --- |
| Virtual machines and virtual machine scale sets should have encryption at host enabled | Encryption at host |
| Windows virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Encryption at host or Azure Disk Encryption covering the applicable disks |
| Linux virtual machines should enable Azure Disk Encryption or EncryptionAtHost | Encryption at host or Azure Disk Encryption covering the applicable disks |

The Windows and Linux recommendations consolidate checks for both technologies. Microsoft lists both as high-severity recommendations in its compute recommendation reference. The host-specific built-in Azure Policy supports Audit, Deny and Disabled effects. Depending on the assigned policies and assessment scope, you may encounter the controls together or separately.

The Windows and Linux policies rely on Azure Machine Configuration prerequisites. An absent assessment is therefore not proof of compliance. Check whether the relevant policy is assigned, whether the machine is in scope and whether its assessment prerequisites are in place. For Azure VMs, these include the Machine Configuration extension and a managed identity. Review the impact of adding a system-assigned identity to VMs that already use a user-assigned identity before deploying the prerequisite initiative.

Microsoft documentation:

- [Compute security recommendations in Microsoft Defender for Cloud](https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-compute)
- [Azure Policy built-in definitions](https://learn.microsoft.com/en-us/azure/governance/policy/samples/built-in-policies)
- [Defender for Cloud release notes archive: unified disk encryption assessment](https://learn.microsoft.com/en-us/azure/defender-for-cloud/release-notes-archive)
- [Azure Machine Configuration prerequisites](https://learn.microsoft.com/en-us/azure/governance/machine-configuration/overview/02-setup-prerequisites)

## What are the available encryption options in Azure?

### Server-Side Encryption (SSE)

Azure managed disks are encrypted at rest by default. In a standard configuration, Azure uses platform-managed keys (PMK), which are managed by Microsoft. This is what you see when the Azure portal reports **SSE with PMK**.

Without Encryption at host, this encryption occurs within the storage infrastructure. It protects the persisted content of managed OS and data disks, but SSE itself does not cover local disk caches or temporary disks, nor does it provide the host-to-storage encryption coverage addressed by this recommendation.

If your organization needs control over the encryption keys, you can configure customer-managed keys (CMK) through a Disk Encryption Set (DES) backed by an appropriate key management service, such as Azure Key Vault.

### Guest encryption

The guest is the operating system installed inside the virtual machine, such as Windows Server or Linux. Guest encryption means that the operating system encrypts the disk volume itself, using BitLocker on Windows or dm-crypt on Linux. When an application writes data to an encrypted volume, the guest encrypts that data before it leaves the VM. When the application reads it back, the guest decrypts it.

This is why the infographic shows encryption starting at the guest OS for ADE, at the compute host for Encryption at host, and at Azure Storage for SSE alone. With guest encryption, encrypted volume data stays encrypted when stored in disk caches and passed to the underlying storage infrastructure. It does not mean that VM memory is encrypted or that an attacker with access to an unlocked, running guest cannot read its data.

ADE is Azure's managed implementation of guest disk encryption. Independently configured BitLocker or dm-crypt is also guest encryption, but it does not by itself establish that Azure Disk Encryption or Encryption at host is enabled.

Microsoft documentation: [Overview of managed disk encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview).

### Azure Disk Encryption (ADE)

Azure Disk Encryption is a specific Azure feature, not the general term for encryption of Azure disks. ADE uses the native encryption technology of the guest operating system:

- Windows: BitLocker.
- Linux: dm-crypt.

ADE is integrated with Azure Key Vault for managing the encryption secrets and, optionally, key encryption keys. Encryption occurs inside the guest rather than relying solely on the underlying storage or compute host. This also means that guest CPU resources are involved.

When Azure Disk Encryption is reported as disabled, this does not mean that the managed disk is stored unencrypted. It means the ADE feature is not enabled. It also does not establish whether an administrator has independently configured BitLocker or Linux encryption inside the guest.

### Encryption at host

Encryption at host is configured at the virtual machine level. The Azure compute host performs the encryption, outside the guest operating system, without using the VM's own CPU for this operation. Microsoft documents that the feature does not impact VM performance.

The feature protects disk caches, temporary storage where present, and the storage data path from the compute host. With host encryption, data is already encrypted when it reaches Azure Storage. Do not interpret this as an additional independent SSE encryption pass: Microsoft explains that the host provides the encryption for these disks instead of the storage service performing it on arrival.

Temporary disks and ephemeral OS disks use PMK with Encryption at host. Persistent OS and data disk caches use PMK or CMK according to the encryption configuration of their respective disks.

There is an important nuance: Microsoft documents that VM size series from v5 onward already provide at-rest encryption for temporary and, when used, ephemeral OS disks. Some VM sizes do not have temporary disks at all. That reduces the exposure of those particular storage locations, but it does not prove that the full Encryption at host feature is configured.

### Confidential disk encryption

For confidential computing workloads, Azure also supports confidential OS disk encryption on supported Confidential VMs. It binds access to the relevant disk keys to the VM's trusted execution environment via its TPM, providing a different trust boundary from ordinary host encryption. Confidential temporary disk encryption is available as an opt-in feature on supported configurations.

This is a specialized architectural option, not a prerequisite for resolving the recommendations on normal Windows and Linux VMs. Microsoft's comparison notes that confidential disk encryption does not currently have an applicable Defender for Cloud disk encryption recommendation of its own.

Microsoft documentation:

- [Server-side encryption of Azure Disk Storage](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption)
- [Azure VM security overview](https://learn.microsoft.com/en-us/azure/security/fundamentals/virtual-machines-overview)
- [Windows ADE documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/disk-encryption-overview)
- [Linux ADE documentation](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disk-encryption-overview)
- [Comparison of managed disk encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview)

## What does Encryption at host protect?

![Azure VM encryption data flow: SSE with platform-managed and customer-managed keys, Azure Disk Encryption, and Encryption at host](/images/posts/azure-vm-encryption-data-flow.png)

The infographic follows a disk write from the guest through the compute host to persistent storage. Green denotes disk data protected by the illustrated encryption mechanism; amber denotes portions not covered by that mechanism. The key-management options change who manages the keys, not where SSE performs encryption. The diagram does not depict encryption of VM memory or other network traffic.


The following comparison focuses on the protection provided by each mechanism, assuming supported managed-disk configurations. It does not imply that every VM has local temporary storage or that each encryption method is an independent layer applied to the same data.

| Protection | SSE alone | Encryption at host | ADE |
| --- | --- | --- | --- |
| Persistent OS and data disks at rest | Yes | Yes | Yes, for encrypted volumes |
| Disk caches | Not provided by SSE | Yes | Encrypted volume data |
| Temporary disks | Not provided by SSE* | Yes | Supported configurations |
| Encrypted compute-to-storage data path provided by the mechanism | No | Yes | Yes, for encrypted volume data |
| Encryption performed inside the guest | No | No | Yes |
| Guest VM CPU used for encryption | No | No | Yes |
| Satisfies host-specific Azure Policy | No | Yes | No |
| Satisfies unified Windows/Linux check | No | Yes | Yes, when configured as required |

* VM size series from v5 onward provide their own at-rest encryption for temporary and ephemeral OS disks. Check the actual VM size and its storage configuration.

Encryption reduces the exposure of data stored on the infrastructure and in the storage data path. At the same time, this is not a control that prevents ransomware, blocks access to data from a compromised running VM, or prevents an Azure administrator with sufficient permissions from accessing disk data through otherwise authorized Azure operations. Encryption at host is also not a replacement for application-level encryption, TLS, or access control.

If you require a cryptographic boundary independent of Azure storage access, separately assess guest or application encryption, key custody, and the supportability of the chosen design. Do not simply enable BitLocker to resolve a host encryption finding. Restrict privileges for disk attachment, snapshot creation and export, in addition to configuring encryption.

Further reading: [Azure managed disk encryption overview](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview).

## Azure Disk Encryption is being retired

This is where the remediation guidance becomes particularly relevant. Even though the Windows and Linux recommendations still accept ADE, I would not introduce it on a new deployment to resolve the finding.

Microsoft has scheduled the retirement of Azure Disk Encryption for **15 September 2028**. Microsoft's guidance is to deploy new VMs using Encryption at host, or evaluate confidential VM OS disk encryption for confidential workloads. Microsoft warns that existing ADE workloads may continue running at retirement, but their encrypted disks will no longer unlock on a subsequent VM reboot. That is an availability risk, not merely a compliance issue.

If you already use ADE, plan your migration well before that date. Include ADE-dependent backups and recovery procedures in the migration plan. Do not delete encryption keys or assume that simply removing the ADE extension decrypts the disks or makes the VM eligible for Encryption at host.

Microsoft's migration process is documented separately and can require replacement VMs or disks. It includes a distinct migration path for Linux VMs with encrypted OS disks, which cannot be decrypted in place using ADE's supported process.

Microsoft documentation:

- [ADE retirement and recommended encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview)
- [Migrate from Azure Disk Encryption to Encryption at host](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-migrate)

## How do we verify the configuration?

### Method 1: Azure portal

Open the [Azure portal](https://portal.azure.com/) and navigate to **Virtual machines**. Select the VM you want to check.

Under **Settings > Disks**, look at the **Encryption** column for the OS and data disks. The information bubble explains the available values:

| Value | Meaning |
| --- | --- |
| SSE with PMK | Server-side encryption using a Microsoft platform-managed key, the default for managed disks. |
| SSE with CMK | Server-side encryption using a customer-managed key. |
| ADE | Azure Disk Encryption. |

To check Encryption at host, return to **Overview > Properties > Disks**. This section lists the OS disk, Encryption at host, Azure disk encryption, Ephemeral OS disk and data disks. Check the value next to **Encryption at host**.

For a second check, open **JSON View** from the Overview pane and look for the `properties.securityProfile.encryptionAtHost` property. The following is a simplified example of the relevant resource JSON, with unrelated fields omitted:

```json
{
  "properties": {
    "securityProfile": {
      "securityType": "TrustedLaunch",
      "uefiSettings": {
        "secureBootEnabled": true,
        "vTpmEnabled": true
      }
    }
  }
}
```

The `encryptionAtHost` property is absent. Microsoft documents that the feature defaults to disabled unless explicitly set to true. For a VM with Encryption at host enabled, the corresponding security profile contains:

```json
{
  "properties": {
    "securityProfile": {
      "encryptionAtHost": true,
      "securityType": "TrustedLaunch",
      "uefiSettings": {
        "secureBootEnabled": true,
        "vTpmEnabled": true
      }
    }
  }
}
```

Microsoft documentation: [Compute REST API: SecurityProfile](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update?view=rest-compute-2025-04-01#securityprofile) and [Managed disk encryption options](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-overview).

### Method 2: Azure Resource Graph (KQL)

Checking each VM individually is not particularly efficient, especially if you are dealing with multiple subscriptions. Azure Resource Graph allows you to query the Azure resource configuration across the subscriptions you have permission to read.

**Where to run these queries:**

1. Open the Azure portal.
2. Search for **Resource Graph Explorer**.
3. Set the directory, management group or subscription scope you want to assess.
4. Paste the query and select **Run query**.
5. Review the results and export to CSV if you need to document the assessment.

These queries use the `Resources` table in Azure Resource Graph. Do not run them directly in Microsoft Sentinel Logs or Defender XDR Advanced Hunting, which use different data sources.

Microsoft documentation: [Run your first Azure Resource Graph query in the portal](https://learn.microsoft.com/en-us/azure/governance/resource-graph/first-query-portal).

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
    SecureBoot = tobool(properties.securityProfile.uefiSettings.secureBootEnabled),
    vTPM = tobool(properties.securityProfile.uefiSettings.vTpmEnabled)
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
    SecureBoot,
    vTPM,
    SecurityProfile = properties.securityProfile,
    id
| order by EncryptionStatus asc, VMName asc
```

The query intentionally distinguishes an absent setting from an explicitly disabled setting. Both are remediation candidates for the host-specific control. The security profile and other columns help establish context rather than treating Trusted Launch as evidence of disk encryption.

| EncryptionAtHost | EncryptionStatus | Interpretation |
| --- | --- | --- |
| true | Enabled | The resource model is configured for host encryption. |
| false | Disabled | The feature is explicitly disabled. |
| null / blank | Not configured | The property is absent or not available in the returned model. Confirm with the Compute API if unexpected; the documented default is disabled. |

The `OSCache` column tells us the configured OS disk cache mode. `ReadWrite` or `ReadOnly` means caching is configured. `None` does not prove the VM has no other local storage or data-disk caches. Check data disks, temporary storage availability and the VM size as part of your assessment.

To focus on the affected VMs, append:

```kusto
| where EncryptionStatus != "Enabled"
```

To obtain an overview by operating system and encryption status, instead append this to the first full query:

```kusto
| summarize VMCount = count() by OSType, EncryptionStatus
| order by OSType asc, EncryptionStatus asc
```

#### Query 2: Validate a specific VM

```kusto
Resources
| where type =~ "microsoft.compute/virtualmachines"
| where name =~ "vm-example-01"
| project
    name,
    subscriptionId,
    resourceGroup,
    VMSize = tostring(properties.hardwareProfile.vmSize),
    EncryptionAtHost = tobool(properties.securityProfile.encryptionAtHost),
    SecurityType = tostring(properties.securityProfile.securityType),
    OSCache = tostring(properties.storageProfile.osDisk.caching),
    SecurityProfile = properties.securityProfile,
    DataDisks = properties.storageProfile.dataDisks,
    id
```

Replace `vm-example-01` with the server name. Filter on `id` or also specify the subscription and resource group if several VMs have the same name.

#### Query 3: Check virtual machine scale set models

Scale sets store the property in a different location. Query their VM profile separately.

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

This checks the scale set model, not the effective encryption status of every instance. Flexible orchestration also exposes individual VMs as VM resources, which can be investigated with the first query. For an existing scale set, separately verify existing instances through the Compute API and the appropriate orchestration workflow.

#### Query 4: Validate managed disk key configuration

```kusto
Resources
| where type =~ "microsoft.compute/disks"
| project
    DiskName = name,
    subscriptionId,
    resourceGroup,
    location,
    DiskType = tostring(sku.name),
    EncryptionType = tostring(properties.encryption.type),
    DiskEncryptionSetId = tostring(properties.encryption.diskEncryptionSetId),
    ManagedBy = managedBy,
    id
| order by DiskName asc
```

The disk `EncryptionType` and DES reference are useful for distinguishing platform-managed and customer-managed keys. An absent encryption type is not evidence that SSE is turned off. This query does not validate ADE or host encryption: those require VM-level and, where applicable, guest-level evidence.


## What is the impact of enabling Encryption at host?

The implementation is generally straightforward for a supported VM that has never used ADE. The main operational risk is the required stop/deallocate and start cycle, not an encryption process running inside the guest.

| Consideration | Impact and mitigation |
| --- | --- |
| Service availability | An existing VM must release its compute allocation and be allocated again. Schedule downtime and confirm application redundancy. A guest reboot alone is insufficient. |
| Temporary storage | Local temporary disk contents are disposable and may be lost during deallocation. Verify that no persistent application data is stored there. For ephemeral OS disks, review the VM's lifecycle and reimage/replacement implications separately. |
| VM size and region | Not every size supports host encryption. Validate the specific SKU in its region and subscription. If resizing is needed, assess that as a separate change. |
| Capacity | Azure may be unable to reallocate the requested VM size immediately. Have a recovery plan, including capacity and placement considerations. |
| Prior ADE configuration | Existing or previously ADE-enabled VMs cannot directly use this feature. Use Microsoft's supported migration process instead. |
| Disk compatibility | Ultra Disk and Premium SSD v2 disks with 512e sectors created before 13 May 2023 require Microsoft's documented snapshot-and-new-disk procedure. |
| Key management | Existing PMK configurations do not require a customer Key Vault simply to enable host encryption. CMK introduces dependencies on key availability, access and lifecycle management. |
| Performance | Microsoft states that host encryption does not consume guest CPU resources or affect VM performance. Still validate application health after the change. |
| Networking and dependencies | Confirm address allocation, DNS, load balancer membership and application connectivity. Plan a graceful shutdown where required. |

For example, consider a server running X business services. Before stopping it, identify which services depend on it, whether another server can take over, and when the business can tolerate downtime. Start with a less critical workload and use what you learn to plan the next group of servers.

Microsoft documentation for the technical restrictions and operational risks:

- [Encryption at host restrictions](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-host-based-encryption-portal#restrictions)
- [Azure VM allocation failures](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/allocation-failure)
- [Managed disks and temporary disk behavior](https://learn.microsoft.com/en-us/azure/virtual-machines/managed-disks-overview)
- [Managed disk encryption and key management](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption)

## Best practice: How to enable Encryption at host

I would treat this finding as food for thought. Do we have Encryption at host enabled? If not, what does that mean for our environment, and what would it take to enable it? Once we understand the existing protection and the impact on our workloads, we can start making a plan. Start small, test the change and gradually work through the remaining virtual machines. The following steps combine Microsoft’s documented technical requirements with practical change-planning considerations.

### Step 1: Prepare an inventory and validate prerequisites

Run the Resource Graph queries above and group the affected resources by subscription, OS, VM SKU, business criticality and redundancy. Confirm that:

- The VM size supports host encryption in its region.
- The subscription has the EncryptionAtHost feature registered.
- The VM and its disks do not have an incompatible ADE history. Check current extension and disk encryption status, change records and deployment history as appropriate. Absence of the ADE extension does not prove that ADE was never used.
- The disk types and configurations satisfy the documented restrictions.
- A valid recovery plan and application-consistent backup are available where required, and workload owners have agreed to the maintenance window.
- The operator has the required Azure permissions to read, update, deallocate and start the affected VMs. Subscription feature registration may require additional permissions.

If the VM has previously used ADE, stop here and follow the dedicated [Microsoft migration guidance](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-migrate). Do not apply a generic host-encryption script against it.

Microsoft documentation: [Encryption at host restrictions and prerequisites](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-host-based-encryption-portal#restrictions), [ADE migration](https://learn.microsoft.com/en-us/azure/virtual-machines/disk-encryption-migrate), and [Azure VM backup overview](https://learn.microsoft.com/en-us/azure/backup/backup-azure-vms-introduction).

### Step 2: Enable the subscription feature

The following examples use Azure CLI in Azure Cloud Shell (Bash). First select the correct subscription and check feature registration.

```bash
az account set --subscription "<subscription-id>"

az feature show \
  --namespace Microsoft.Compute \
  --name EncryptionAtHost \
  --query properties.state \
  --output tsv
```

If it is not registered, and you have approval to register it, run:

```bash
az feature register \
  --namespace Microsoft.Compute \
  --name EncryptionAtHost
```

Wait until the state returned by the first command is `Registered`. Registration alone does not enable host encryption on any existing VM. Repeat the check for every subscription in scope.

Microsoft documentation: [Register EncryptionAtHost and verify registration](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-host-based-encryption-portal#prerequisites) and [Azure CLI prerequisites](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli#prerequisites).

### Step 3: Verify VM SKU support

Set the region and size to match the VM being assessed. The Resource SKUs API exposes the `EncryptionAtHostSupported` capability.

```bash
location="westeurope"
vmSize="Standard_D2s_v5"

az vm list-skus \
  --location "$location" \
  --resource-type virtualMachines \
  --all \
  --query "[?name=='$vmSize'].{Size:name,EncryptionAtHost:capabilities[?name=='EncryptionAtHostSupported'].value | [0],Restrictions:restrictions}" \
  --output json
```

Look for `True` in the capability result. Also review any SKU restrictions, because feature support does not guarantee that the VM size can be allocated in the selected subscription or availability zone. An empty result or missing capability should be investigated rather than treated as supported.

Microsoft documentation: [Find supported VM sizes with Azure CLI](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli#finding-supported-vm-sizes).

### Step 4: Enable the feature on an existing VM

#### Option A: Azure portal

After validating the prerequisites and obtaining an approved maintenance window:

1. Open the VM in the Azure portal.
2. Stop the VM and wait for the state **Stopped (deallocated)**. Stopping Windows or Linux from within the guest is not the same as releasing the Azure compute allocation.
3. Open **Settings > Disks**, then **Additional settings**.
4. If the **Encryption at host** option is available, set it to **Yes** and save.
5. Start the VM again and confirm that it reaches the running state.
6. Verify the encryption configuration and application availability.

If the portal does not expose the option, use the documented Azure CLI method below after checking feature registration, compatibility and permissions. Do not bypass an eligibility error.

Microsoft documentation: [Enable Encryption at host in the Azure portal](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-host-based-encryption-portal). The portal guide covers new deployments and changing the setting to disable host encryption on existing VMs; the CLI guide below explicitly documents enabling it on an existing VM.

#### Option B: Azure CLI

The following example targets a single VM. It is intentionally not a bulk remediation script. It will interrupt the workload and should only be used during an approved change.

```bash
# Bash / Azure Cloud Shell
set -e
rgName="<resource-group>"
vmName="<vm-name>"

# Review the current settings first.
az vm show \
  --resource-group "$rgName" \
  --name "$vmName" \
  --query securityProfile

# Release the existing compute allocation.
az vm deallocate \
  --resource-group "$rgName" \
  --name "$vmName"

# Enable host encryption without replacing other security profile settings.
az vm update \
  --resource-group "$rgName" \
  --name "$vmName" \
  --set securityProfile.encryptionAtHost=true

# Allocate and start the VM again.
az vm start \
  --resource-group "$rgName" \
  --name "$vmName"

# Verify the resource configuration.
az vm show \
  --resource-group "$rgName" \
  --name "$vmName" \
  --query securityProfile.encryptionAtHost \
  --output tsv
```

The expected output from the last command is `true`. If the update or start fails, investigate before continuing. A failed operation may leave the VM deallocated, so have an operator available to recover the workload. The change does not require enabling ADE, installing BitLocker, or creating a Disk Encryption Set when using PMK.

Microsoft documentation: [Enable Encryption at host using Azure CLI](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli).

### Step 5: Handle Virtual Machine Scale Sets separately

A scale set has a VM model as well as running instances. Do not assume that changing the model protects every existing instance immediately.

After confirming compatibility and reviewing the scale set's orchestration mode, upgrade policy, health probes and service capacity, the documented model change is:

```bash
az vmss update \
  --resource-group "<resource-group>" \
  --name "<scale-set-name>" \
  --set virtualMachineProfile.securityProfile.encryptionAtHost=true

az vmss show \
  --resource-group "<resource-group>" \
  --name "<scale-set-name>" \
  --query virtualMachineProfile.securityProfile.encryptionAtHost \
  --output tsv
```

New instances use the updated model. Existing instances require an explicit rollout plan: apply the correct model update and deallocation/reallocation process for the orchestration mode, or replace instances in controlled batches where that is appropriate for the workload. Verify host encryption for each instance rather than declaring success from the model alone.

For stateless production workloads, consider adding healthy capacity before replacing old instances. For stateful workloads, confirm data persistence and recovery requirements before any reimage or replacement. Avoid simultaneous downtime across the entire scale set.

Microsoft documentation:

- [Encryption at host for virtual machine scale sets](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli)
- [Modify an Azure virtual machine scale set](https://learn.microsoft.com/en-us/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-upgrade-scale-set)
- [Scale set upgrade policy modes](https://learn.microsoft.com/en-us/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-upgrade-policy)

### Step 6: Verify the change

Once the VM is running again:

1. Confirm `securityProfile.encryptionAtHost` is `true` using the Azure CLI or the VM JSON View.
2. Re-run the Resource Graph queries after the resource index has refreshed.
3. Validate operating system health, disk availability, network connectivity and application functionality.
4. Confirm the original protections, including Trusted Launch, Secure Boot and vTPM where configured, remain as intended.
5. Revisit the Defender for Cloud recommendation after the next assessment cycle. Check policy assignment and Machine Configuration health if the finding persists.

The recommendation being marked healthy is useful evidence, but it does not replace checking the resource configuration and application health. Document both technical and operational validation in the change record.

If the feature must be disabled as part of an approved rollback, Microsoft requires a deallocation before disabling it. Reallocate the VM and verify service functionality afterward. If the issue is Azure capacity, simply disabling host encryption does not guarantee that an allocation will succeed. Follow the documented allocation troubleshooting and your recovery plan.

Microsoft documentation: [Check the status of Encryption at host using Azure CLI](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/disks-enable-host-based-encryption-cli#check-the-status-of-encryption-at-host-for-a-vm), [Azure Resource Graph Explorer](https://learn.microsoft.com/en-us/azure/governance/resource-graph/first-query-portal), and [Disable Encryption at host](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-host-based-encryption-portal#disable-encryption-at-host).

### Step 7: Incorporate Encryption at host into your deployment standard

For new VMs, make Encryption at host part of the standard deployment configuration. In the Azure portal this is selected on the Disks tab when creating the VM. For Infrastructure as Code, ensure the VM security profile includes `encryptionAtHost: true` without discarding other required security settings. For scale sets, use the corresponding VM profile setting.

The built-in Azure Policy **Virtual machines and virtual machine scale sets should have encryption at host enabled** allows you to audit resources or deny noncompliant deployments and applicable resource updates. Start with Audit to understand the impact, review any legitimate exceptions, and move to Deny once your deployment templates and supported SKU choices are ready.

Deny is a preventive guardrail. It will not automatically encrypt existing VMs, and it may block otherwise legitimate updates to a noncompliant VM. Test the policy in a limited scope before applying it broadly. Document exceptions with an owner, reason, compensating controls and an expiry or review date.

Microsoft documentation: [Azure Policy built-in definitions](https://learn.microsoft.com/en-us/azure/governance/policy/samples/built-in-policies).

## Conclusion

An encrypted managed disk is not the same as a virtual machine with Encryption at host enabled. Both questions need to be answered separately.

That distinction matters. We should not report an unencrypted managed disk when Azure's standard storage encryption is already in place. We should report the missing host encryption configuration and explain what that means for the VM's actual storage exposure. The practical risk depends on the VM size, disk types, cache settings, workload and threat model.

For most standard Azure VM deployments, I recommend Encryption at host with the existing managed-disk key model, unless a separate requirement justifies customer-managed or confidential disk encryption. With ADE approaching retirement, introducing ADE solely to satisfy the recommendation makes little sense.

Use the recommendation as a starting point for understanding your encryption posture. Once you know what is protected and what is missing, work with the workload owners to plan a phased implementation that makes sense for the environment.
