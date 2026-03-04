use crate::{expect, ProcResult};

#[cfg(feature = "serde1")]
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::BufRead};

/// Represents the data from `/proc/cpuinfo`.
///
/// The `fields` field stores the fields that are common among all CPUs.  The `cpus` field stores
/// CPU-specific info.
///
/// For common fields, there are methods that will return the data, converted to a more appropriate
/// data type.  These methods will all return `None` if the field doesn't exist, or is in some
/// unexpected format (in that case, you'll have to access the string data directly).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde1", derive(Serialize, Deserialize))]
pub struct CpuInfo {
    /// This stores fields that are common among all CPUs
    pub fields: HashMap<String, String>,
    pub cpus: Vec<HashMap<String, String>>,
}

impl crate::FromBufRead for CpuInfo {
    fn from_buf_read<R: BufRead>(r: R) -> ProcResult<Self> {
        let mut list = Vec::new();
        let mut map = Some(HashMap::new());

        // the first line of a cpu block must start with "processor"
        let mut found_first = false;

        // Collect header lines (before any per-CPU block) so we can fall back
        // to them on architectures like s390x where /proc/cpuinfo may lack
        // per-CPU "cpu number" sections entirely (e.g. single-CPU QEMU VMs).
        let mut header = HashMap::new();
        let mut s390x_cpu_count: usize = 0;

        for line in r.lines().flatten() {
            if !line.is_empty() {
                let mut s = line.split(':');
                let key = expect!(s.next());
                if !found_first
                    && (key.trim() == "processor" || key.trim() == "cpu number")
                {
                    found_first = true;
                }
                if !found_first {
                    if let Some(value) = s.next() {
                        let trimmed_key = key.trim();
                        header.insert(trimmed_key.to_owned(), value.trim().to_owned());
                        // On s390x, "processor N: ..." lines appear in the
                        // header. Count them to know how many CPUs exist.
                        if trimmed_key.starts_with("processor ") {
                            s390x_cpu_count += 1;
                        }
                    }
                    continue;
                }
                if let Some(value) = s.next() {
                    let key = key.trim().to_owned();
                    let value = value.trim().to_owned();

                    map.get_or_insert(HashMap::new()).insert(key, value);
                }
            } else if let Some(map) = map.take() {
                if !map.is_empty() {
                    list.push(map);
                }
                found_first = false;
            }
        }
        if let Some(map) = map.take() {
            if !map.is_empty() {
                list.push(map);
            }
        }

        // On s390x, /proc/cpuinfo may contain only a header section with
        // "processor N:" lines but no per-CPU "cpu number" blocks.
        // Synthesize CPU entries from the header so callers like num_cores()
        // return the correct count.
        if list.is_empty() && !header.is_empty() {
            let cpu_count = s390x_cpu_count.max(1);
            for i in 0..cpu_count {
                let mut cpu_map = header.clone();
                cpu_map.insert("cpu number".to_owned(), i.to_string());
                // Remove s390x "processor N" keys — they are per-line summary
                // entries, not per-CPU fields.
                cpu_map.retain(|k, _| !k.starts_with("processor "));
                list.push(cpu_map);
            }
        }

        // find properties that are the same for all cpus
        assert!(!list.is_empty());

        let common_fields: Vec<String> = list[0]
            .iter()
            .filter_map(|(key, val)| {
                if list.iter().all(|map| map.get(key).map_or(false, |v| v == val)) {
                    Some(key.clone())
                } else {
                    None
                }
            })
            .collect();

        let mut common_map = HashMap::new();
        for (k, v) in &list[0] {
            if common_fields.contains(k) {
                common_map.insert(k.clone(), v.clone());
            }
        }

        for map in &mut list {
            map.retain(|k, _| !common_fields.contains(k));
        }

        Ok(CpuInfo {
            fields: common_map,
            cpus: list,
        })
    }
}

impl CpuInfo {
    /// Get the total number of cpu cores.
    ///
    /// This is the number of entries in the `/proc/cpuinfo` file.
    pub fn num_cores(&self) -> usize {
        self.cpus.len()
    }

    /// Get info for a specific cpu.
    ///
    /// This will merge the common fields with the cpu-specific fields.
    ///
    /// Returns None if the requested cpu index is not found.
    pub fn get_info(&self, cpu_num: usize) -> Option<HashMap<&str, &str>> {
        self.cpus.get(cpu_num).map(|info| {
            self.fields
                .iter()
                .chain(info.iter())
                .map(|(k, v)| (k.as_ref(), v.as_ref()))
                .collect()
        })
    }

    /// Get the content of a specific field associated to a CPU
    ///
    /// If the field is not found in the set of CPU-specific fields, then
    /// it is returned from the set of common fields.
    ///
    /// Returns None if the requested cpu index is not found, or if the field
    /// is not found.
    pub fn get_field(&self, cpu_num: usize, field_name: &str) -> Option<&str> {
        self.cpus.get(cpu_num).and_then(|cpu_fields| {
            cpu_fields
                .get(field_name)
                .or_else(|| self.fields.get(field_name))
                .map(|s| s.as_ref())
        })
    }

    pub fn model_name(&self, cpu_num: usize) -> Option<&str> {
        self.get_field(cpu_num, "model name")
    }

    pub fn vendor_id(&self, cpu_num: usize) -> Option<&str> {
        self.get_field(cpu_num, "vendor_id")
    }

    /// May not be available on some older 2.6 kernels
    pub fn physical_id(&self, cpu_num: usize) -> Option<u32> {
        self.get_field(cpu_num, "physical id").and_then(|s| s.parse().ok())
    }

    pub fn flags(&self, cpu_num: usize) -> Option<Vec<&str>> {
        self.get_field(cpu_num, "flags")
            .map(|flags| flags.split_whitespace().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpuinfo_rpi() {
        // My rpi system includes some stuff at the end of /proc/cpuinfo that we shouldn't parse
        let data = r#"processor       : 0
model name      : ARMv7 Processor rev 4 (v7l)
BogoMIPS        : 38.40
Features        : half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm crc32
CPU implementer : 0x41
CPU architecture: 7
CPU variant     : 0x0
CPU part        : 0xd03
CPU revision    : 4

processor       : 1
model name      : ARMv7 Processor rev 4 (v7l)
BogoMIPS        : 38.40
Features        : half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm crc32
CPU implementer : 0x41
CPU architecture: 7
CPU variant     : 0x0
CPU part        : 0xd03
CPU revision    : 4

processor       : 2
model name      : ARMv7 Processor rev 4 (v7l)
BogoMIPS        : 38.40
Features        : half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm crc32
CPU implementer : 0x41
CPU architecture: 7
CPU variant     : 0x0
CPU part        : 0xd03
CPU revision    : 4

processor       : 3
model name      : ARMv7 Processor rev 4 (v7l)
BogoMIPS        : 38.40
Features        : half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae evtstrm crc32
CPU implementer : 0x41
CPU architecture: 7
CPU variant     : 0x0
CPU part        : 0xd03
CPU revision    : 4

Hardware        : BCM2835
Revision        : a020d3
Serial          : 0000000012345678
Model           : Raspberry Pi 3 Model B Plus Rev 1.3
"#;

        let r = std::io::Cursor::new(data.as_bytes());

        use crate::FromRead;

        let info = CpuInfo::from_read(r).unwrap();
        assert_eq!(info.num_cores(), 4);
        let info = info.get_info(0).unwrap();
        assert!(info.get("model name").is_some());
        assert!(info.get("BogoMIPS").is_some());
        assert!(info.get("Features").is_some());
        assert!(info.get("CPU implementer").is_some());
        assert!(info.get("CPU architecture").is_some());
        assert!(info.get("CPU variant").is_some());
        assert!(info.get("CPU part").is_some());
        assert!(info.get("CPU revision").is_some());
    }

    #[test]
    fn test_cpuinfo_s390x() {
        // s390x has a different /proc/cpuinfo format: per-CPU blocks start
        // with "cpu number" instead of "processor", and "processor N:" lines
        // appear in the summary section with a different format.
        let data = r#"vendor_id       : IBM/S390
# processors    : 4
bogomips per cpu: 1167.00
max thread id   : 0
features	: esan3 zarch stfle msa ldisp eimm dfp edat etf3eh highgprs te vx vxd vxe gs vxe2 vxp sort dflt sie
processor 0: version = FF,  identification = 07DE38,  machine = 8562
processor 1: version = FF,  identification = 07DE38,  machine = 8562
processor 2: version = FF,  identification = 07DE38,  machine = 8562
processor 3: version = FF,  identification = 07DE38,  machine = 8562

cpu number      : 0
physical id     : 0
core id         : 0
book id         : 0
drawer id       : 0
dedicated       : 0
address         : 0
siblings        : 1
cpu cores       : 1

cpu number      : 1
physical id     : 1
core id         : 1
book id         : 1
drawer id       : 1
dedicated       : 0
address         : 1
siblings        : 1
cpu cores       : 1

cpu number      : 2
physical id     : 2
core id         : 2
book id         : 2
drawer id       : 2
dedicated       : 0
address         : 2
siblings        : 1
cpu cores       : 1

cpu number      : 3
physical id     : 3
core id         : 3
book id         : 3
drawer id       : 3
dedicated       : 0
address         : 3
siblings        : 1
cpu cores       : 1
"#;

        let r = std::io::Cursor::new(data.as_bytes());

        use crate::FromRead;

        let info = CpuInfo::from_read(r).unwrap();
        assert_eq!(info.num_cores(), 4);
        assert_eq!(
            info.get_field(0, "cpu number"),
            Some("0")
        );
        assert_eq!(
            info.get_field(2, "address"),
            Some("2")
        );
    }

    #[test]
    fn test_cpuinfo_s390x_single_cpu_no_per_cpu_blocks() {
        // On s390x QEMU VMs with a single CPU, /proc/cpuinfo may have no
        // per-CPU "cpu number" blocks at all — just a header with a single
        // "processor 0:" line.
        let data = r#"vendor_id       : IBM/S390
# processors    : 1
bogomips per cpu: 13370.00
max thread id   : 0
features	: esan3 zarch stfle msa ldisp eimm etf3eh highgprs vx vxd vxe2
facilities      : 0 1 2 3 4 7 9 16 17 18 19 21 22 24 25 27 30 31 32 33 34 35 37 40 41 45 49 51 52 53 57
processor 0: version = 00,  identification = 000000,  machine = 8561
"#;

        let r = std::io::Cursor::new(data.as_bytes());

        use crate::FromRead;

        let info = CpuInfo::from_read(r).unwrap();
        assert_eq!(info.num_cores(), 1);
        assert_eq!(info.get_field(0, "cpu number"), Some("0"));
        assert_eq!(info.get_field(0, "vendor_id"), Some("IBM/S390"));
    }

    #[test]
    fn test_cpuinfo_s390x_multi_cpu_no_per_cpu_blocks() {
        // s390x with multiple CPUs but no "cpu number" blocks.
        let data = r#"vendor_id       : IBM/S390
# processors    : 2
bogomips per cpu: 13370.00
max thread id   : 0
features	: esan3 zarch stfle msa ldisp eimm etf3eh highgprs vx vxd vxe2
processor 0: version = 00,  identification = 000000,  machine = 8561
processor 1: version = 00,  identification = 000001,  machine = 8561
"#;

        let r = std::io::Cursor::new(data.as_bytes());

        use crate::FromRead;

        let info = CpuInfo::from_read(r).unwrap();
        assert_eq!(info.num_cores(), 2);
        assert_eq!(info.get_field(0, "cpu number"), Some("0"));
        assert_eq!(info.get_field(1, "cpu number"), Some("1"));
    }
}
