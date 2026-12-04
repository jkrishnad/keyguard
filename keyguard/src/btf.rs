//! Small reader for /sys/kernel/btf/vmlinux, finds struct field offsets on the running kernel.

use std::collections::HashMap;

use anyhow::{Context, Result, bail};

const BTF_MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

struct Type {
    kind: u32,
    vlen: u32,
    kind_flag: bool,
    /// Size for structs, target type for typedefs, pointers and functions.
    size_or_type: u32,
    /// Where this type's extra data starts in the types section.
    extra: usize,
}

pub struct Btf {
    data: Vec<u8>,
    types_start: usize,
    strings_start: usize,
    strings_len: usize,
    /// Slot 0 is the void type, real ids start at 1.
    types: Vec<Option<Type>>,
    by_name: HashMap<String, Vec<u32>>,
}

fn u16_at(d: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        d.get(o..o + 2).context("btf truncated")?.try_into()?,
    ))
}

fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        d.get(o..o + 4).context("btf truncated")?.try_into()?,
    ))
}

impl Btf {
    pub fn from_sys_fs() -> Result<Self> {
        let data = std::fs::read("/sys/kernel/btf/vmlinux").context(
            "cannot read /sys/kernel/btf/vmlinux, the kernel needs CONFIG_DEBUG_INFO_BTF",
        )?;
        Self::parse(data)
    }

    fn parse(data: Vec<u8>) -> Result<Self> {
        if u16_at(&data, 0)? != BTF_MAGIC {
            bail!("not a little endian BTF blob");
        }
        let hdr_len = u32_at(&data, 4)? as usize;
        let type_off = u32_at(&data, 8)? as usize;
        let type_len = u32_at(&data, 12)? as usize;
        let str_off = u32_at(&data, 16)? as usize;
        let str_len = u32_at(&data, 20)? as usize;
        let types_start = hdr_len + type_off;
        let strings_start = hdr_len + str_off;

        let mut btf = Btf {
            data,
            types_start,
            strings_start,
            strings_len: str_len,
            types: vec![None],
            by_name: HashMap::new(),
        };

        let mut pos = 0;
        while pos < type_len {
            let base = types_start + pos;
            let name_off = u32_at(&btf.data, base)?;
            let info = u32_at(&btf.data, base + 4)?;
            let size_or_type = u32_at(&btf.data, base + 8)?;
            let vlen = info & 0xffff;
            let kind = (info >> 24) & 0x1f;
            let kind_flag = info >> 31 == 1;
            let extra = pos + 12;
            let extra_len = match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => 12 * vlen as usize,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen as usize,
                _ => 0,
            };
            let id = btf.types.len() as u32;
            let name = btf.string(name_off)?.to_string();
            if !name.is_empty() {
                btf.by_name.entry(name).or_default().push(id);
            }
            btf.types.push(Some(Type {
                kind,
                vlen,
                kind_flag,
                size_or_type,
                extra,
            }));
            pos = extra + extra_len;
        }
        Ok(btf)
    }

    fn string(&self, off: u32) -> Result<&str> {
        let off = off as usize;
        if off >= self.strings_len {
            bail!("btf string offset out of range");
        }
        let start = self.strings_start + off;
        let end = self.data[start..]
            .iter()
            .position(|&b| b == 0)
            .context("unterminated btf string")?;
        Ok(std::str::from_utf8(&self.data[start..start + end])?)
    }

    fn ty(&self, id: u32) -> Result<&Type> {
        self.types
            .get(id as usize)
            .and_then(|t| t.as_ref())
            .with_context(|| format!("btf type {id} not found"))
    }

    /// Skip typedefs and qualifiers to reach the real type.
    fn resolve(&self, mut id: u32) -> Result<u32> {
        for _ in 0..32 {
            let t = self.ty(id)?;
            match t.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = t.size_or_type
                }
                _ => return Ok(id),
            }
        }
        bail!("btf type chain too long")
    }

    /// Byte offset of a field in a struct, looking inside unnamed structs and unions.
    pub fn field_offset(&self, name: &str, field: &str) -> Result<u64> {
        let ids = self
            .by_name
            .get(name)
            .with_context(|| format!("struct {name} not in kernel BTF"))?;
        for &id in ids {
            let t = self.ty(id)?;
            if t.kind == KIND_STRUCT
                && t.vlen > 0
                && let Some(bits) = self.find_member(id, field)?
            {
                if bits % 8 != 0 {
                    bail!("{name}.{field} is a bitfield");
                }
                return Ok(bits / 8);
            }
        }
        bail!("field {name}.{field} not found in kernel BTF")
    }

    fn find_member(&self, id: u32, field: &str) -> Result<Option<u64>> {
        let t = self.ty(id)?;
        for i in 0..t.vlen as usize {
            let m = self.types_start + t.extra + i * 12;
            let m_name = u32_at(&self.data, m)?;
            let m_type = u32_at(&self.data, m + 4)?;
            let raw = u32_at(&self.data, m + 8)?;
            let bit_off = if t.kind_flag { raw & 0xff_ffff } else { raw } as u64;
            let name = self.string(m_name)?;
            if name == field {
                return Ok(Some(bit_off));
            }
            if name.is_empty() {
                let inner = self.resolve(m_type)?;
                let it = self.ty(inner)?;
                if (it.kind == KIND_STRUCT || it.kind == KIND_UNION)
                    && let Some(off) = self.find_member(inner, field)?
                {
                    return Ok(Some(bit_off + off));
                }
            }
        }
        Ok(None)
    }

    /// Number of arguments a kernel function takes, used for the bpf LSM hook.
    pub fn func_arg_count(&self, func: &str) -> Result<u32> {
        let ids = self
            .by_name
            .get(func)
            .with_context(|| format!("function {func} not in kernel BTF"))?;
        for &id in ids {
            let t = self.ty(id)?;
            if t.kind == KIND_FUNC {
                let proto = self.ty(t.size_or_type)?;
                if proto.kind == KIND_FUNC_PROTO {
                    return Ok(proto.vlen);
                }
            }
        }
        bail!("function {func} has no prototype in kernel BTF")
    }
}

/// Each OFF global in the kernel program with its offset on this kernel.
pub struct Offsets(pub Vec<(&'static str, u64)>);

impl Offsets {
    pub fn read(btf: &Btf) -> Result<Self> {
        let fields: [(&'static str, &str, &str); 8] = [
            ("OFF_FILE_INODE", "file", "f_inode"),
            ("OFF_INODE_INO", "inode", "i_ino"),
            ("OFF_INODE_SB", "inode", "i_sb"),
            ("OFF_SB_DEV", "super_block", "s_dev"),
            ("OFF_TASK_MM", "task_struct", "mm"),
            ("OFF_TASK_PARENT", "task_struct", "real_parent"),
            ("OFF_TASK_TGID", "task_struct", "tgid"),
            ("OFF_MM_EXE", "mm_struct", "exe_file"),
        ];
        let mut out = Vec::new();
        for (global, st, field) in fields {
            out.push((global, btf.field_offset(st, field)?));
        }
        Ok(Offsets(out))
    }
}
