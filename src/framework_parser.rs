#![allow(non_snake_case)]
#![allow(deprecated)]
use std::collections::HashMap;

extern crate nom8;

use nom8::Parser;
use std::fmt;

/// Verification-failure error, same helper as uefi_parser's module-1 `verr`.
fn verr<'a>(input: &'a [u8]) -> nom8::Err<nom8::error::Error<&'a [u8]>> {
    nom8::Err::Error(nom8::error::Error::new(input, nom8::error::ErrorKind::Verify))
}

//
// Common data types
//
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub fn guid(input: &[u8]) -> nom8::IResult<&[u8], Guid> {
    let (input, d1) = nom8::number::complete::le_u32(input)?;
    let (input, d2) = nom8::number::complete::le_u16(input)?;
    let (input, d3) = nom8::number::complete::le_u16(input)?;
    // count_fixed macro (u8, le_u8, 8): exactly 8 bytes as [u8; 8]
    let (input, d4s) = nom8::bytes::complete::take(8usize).parse(input)?;
    let mut d4 = [0u8; 8];
    d4.copy_from_slice(d4s);
    Ok((input, Guid {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    }))
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7]
        )
    }
}

//
// HII package header
//
#[derive(Debug, PartialEq, Eq)]
pub struct HiiPackage<'a> {
    pub Length: usize,
    pub Type: HiiPackageType,
    pub Data: Option<&'a [u8]>,
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum HiiPackageType {
    Font,
    String,
    Ifr,
    Keyboard,
    HandlePack,
    Variable,
    DevicePath,
    Unknown(u16),
}

impl From<u16> for HiiPackageType {
    fn from(n: u16) -> HiiPackageType {
        match n {
            0x01 => HiiPackageType::Font,
            0x02 => HiiPackageType::String,
            0x03 => HiiPackageType::Ifr,
            0x04 => HiiPackageType::Keyboard,
            0x05 => HiiPackageType::HandlePack,
            0x06 => HiiPackageType::Variable,
            0x07 => HiiPackageType::DevicePath,
            _ => HiiPackageType::Unknown(n),
        }
    }
}

pub fn hii_package(input: &[u8]) -> nom8::IResult<&[u8], HiiPackage<'_>> {
    let (input, len) = nom8::number::complete::le_u32(input)?;
    let (input, typ) = nom8::number::complete::le_u16(input)?;
    // verify!(value!(len), |val| val >= 6)
    if len < 6 {
        return Err(verr(input));
    }
    // cond_with_error!(len > 6, take!(len - 6))
    let (input, data) = if len > 6 {
        let (i, d) = nom8::bytes::complete::take((len - 6) as usize).parse(input)?;
        (i, Some(d))
    } else {
        (input, None)
    };
    Ok((input, HiiPackage {
        Length: len as usize,
        Type: HiiPackageType::from(typ),
        Data: data,
    }))
}

pub fn hii_string_package_candidate(input: &[u8]) -> nom8::IResult<&[u8], &[u8]> {
    // peek!(helper) >> take!(len)
    let (_, len) = nom8::combinator::peek(hii_string_package_candidate_helper).parse(input)?;
    let (input, dat) = nom8::bytes::complete::take(len).parse(input)?;
    Ok((input, dat))
}

fn hii_string_package_candidate_helper(input: &[u8]) -> nom8::IResult<&[u8], usize> {
    let (input, len) = nom8::number::complete::le_u32(input)?;
    let (input, typ) = nom8::number::complete::le_u16(input)?;
    // verify!(value!(len), |val| val > 0x06 + 0x20): sane total length
    if len <= 0x06 + 0x20 {
        return Err(verr(input));
    }
    // verify!(value!(typ), |val| val == 0x02): string package
    if typ != 0x02 {
        return Err(verr(input));
    }
    let (input, _) = nom8::bytes::complete::take((len - 0x06 - 0x02) as usize).parse(input)?;
    // verify!(le_u16, |val| val == 0): last 2 bytes must be zeroes
    let (input, last) = nom8::number::complete::le_u16(input)?;
    if last != 0 {
        return Err(verr(input));
    }
    Ok((input, len as usize))
}

pub fn hii_form_package_candidate(input: &[u8]) -> nom8::IResult<&[u8], &[u8]> {
    let (_, len) = nom8::combinator::peek(hii_form_package_candidate_helper).parse(input)?;
    let (input, dat) = nom8::bytes::complete::take(len).parse(input)?;
    Ok((input, dat))
}

fn hii_form_package_candidate_helper(input: &[u8]) -> nom8::IResult<&[u8], usize> {
    let (input, len) = nom8::number::complete::le_u32(input)?;
    // verify!(value!(len), |val| val > 0x06)
    if len <= 0x06 {
        return Err(verr(input));
    }
    let (input, typ) = nom8::number::complete::le_u16(input)?;
    if typ != 0x03 {
        return Err(verr(input));
    }
    let (input, op) = nom8::number::complete::le_u8(input)?;
    if op != 0x0E {
        return Err(verr(input));
    }
    // Task 4 intended fix (RED: fw_tests form_candidate_len7/len8): the old
    // nom4 code computed len - 0x06 - 0x01 - 0x02 with only len > 6 verified,
    // so len 7/8 underflowed (debug panic, release wrap). A form package
    // shorter than header(6) + FormSet op(1) + EndFormSet(2) cannot be valid
    // (UEFI 2.11 §33.3.5.2 package Length, §33.3.8.3 op header), so reject
    // cleanly with checked subtraction.
    let skip = match len.checked_sub(0x06 + 0x01 + 0x02) {
        Some(v) => v,
        None => return Err(verr(input)),
    };
    let (input, _) = nom8::bytes::complete::take(skip as usize).parse(input)?;
    // verify!(le_u16, |val| val == 0x020D): last 2 bytes = EndFormSet
    let (input, last) = nom8::number::complete::le_u16(input)?;
    if last != 0x020D {
        return Err(verr(input));
    }
    Ok((input, len as usize))
}

//
// HII string package
//
#[derive(Debug, PartialEq, Eq)]
pub struct HiiStringPackage {
    pub LanguageNameStringOffset: u32,
    pub PrintableLanguageNameOffset: u32,
    pub NumStringPointers: u32,
    pub Attributes: u32,
    pub StringPointers: Vec<u32>,
    pub Strings: Vec<String>,
}

pub fn ucs2_string(input: &[u8]) -> nom8::IResult<&[u8], Vec<u16>> {
    // many_till!(le_u16, verify!(le_u16, n == 0)) + map! push of terminator
    let (input, (mut v, n)) = nom8::multi::many_till(
        nom8::number::complete::le_u16,
        nom8::combinator::verify(nom8::number::complete::le_u16, |n: &u16| *n == 0),
    ).parse(input)?;
    v.push(n);
    Ok((input, v))
}

pub fn string_ucs2(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, s) = ucs2_string(input)?;
    // Strip the terminating 0, same value as the nom4 original.
    Ok((input, String::from_utf16_lossy(&s[..s.len() - 1]).to_string()))
}

pub fn hii_string_package(input: &[u8]) -> nom8::IResult<&[u8], HiiStringPackage> {
    let (input, lnso) = nom8::number::complete::le_u32(input)?;
    let (input, plno) = nom8::number::complete::le_u32(input)?;
    let (input, nsp) = nom8::number::complete::le_u32(input)?;
    let (input, attr) = nom8::number::complete::le_u32(input)?;
    // nom 8 count caps its initial Vec capacity at 64 KiB, so an untrusted
    // huge nsp still fails fast on input exhaustion instead of allocating.
    let (input, sp) = nom8::multi::count(nom8::number::complete::le_u32, nsp as usize).parse(input)?;
    // Judge ruling 2026-12-28 "b - remove phantoms": validate the string
    // pointers against the sequential layout instead of parsing strings
    // blindly. Real-data invariant (verify/check_pointer_frame.py: 415/415
    // real packages; framework arbitration: 16,037/16,048 end exactly at the
    // package end): ptr[0] == 22+4*nsp package-start-relative (Data starts at
    // package offset 6, so Data-relative 16+4*nsp) and each pointer advances
    // by the previous string's consumed bytes (2 per char + 2 terminator).
    // Phantoms parsed from x86 code / random data have garbage pointers
    // (e.g. image f2541673… @0x483A44: nsp=3392 read from instruction bytes).
    let mut strings: Vec<String> = Vec::new();
    let mut expected: u64 = 22 + 4 * nsp as u64; // package-start-relative
    let mut walk = input;
    for i in 0..nsp as usize {
        if (sp[i] as u64) != expected {
            return Err(verr(walk));
        }
        let (r, s) = string_ucs2(walk)?;
        expected += (walk.len() - r.len()) as u64;
        strings.push(s);
        walk = r;
    }
    // The parse must end at the package end: empty rest, or zero padding
    // (vendor packages may pad; non-zero tails are rejected as phantoms).
    if !walk.is_empty() && !walk.iter().all(|&b| b == 0) {
        return Err(verr(walk));
    }
    Ok((walk, HiiStringPackage {
        LanguageNameStringOffset: lnso,
        PrintableLanguageNameOffset: plno,
        NumStringPointers: nsp,
        Attributes: attr,
        StringPointers: sp,
        Strings: strings,
    }))
}

//
// HII form package
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOperation<'a> {
    pub OpCode: IfrOpcode,
    pub Length: u8,
    pub Data: Option<&'a [u8]>,
    /// Judge ruling 2026-12-28 (C refined: "exact, covers everything"): the
    /// COMPLETE op byte slice exactly as parsed — opcode byte, length byte,
    /// and payload — captured at parse time. RawData prints must use this,
    /// never a reconstruction, so the dump is exact by construction.
    pub Raw: &'a [u8],
}

pub fn ifr_operation(input: &[u8]) -> nom8::IResult<&[u8], IfrOperation<'_>> {
    let start = input;
    let (input, opcode) = nom8::number::complete::le_u8(input)?;
    let (input, len) = nom8::number::complete::le_u8(input)?;
    // verify!(value!(len), |val| val >= 2)
    if len < 2 {
        return Err(verr(input));
    }
    // cond_with_error!(len > 2, take!((len - 2) as usize))
    let (input, data) = if len > 2 {
        let (i, d) = nom8::bytes::complete::take((len - 2) as usize).parse(input)?;
        (i, Some(d))
    } else {
        (input, None)
    };
    Ok((input, IfrOperation {
        OpCode: IfrOpcode::from(opcode),
        Length: len,
        Data: data,
        Raw: &start[..start.len() - input.len()],
    }))
}

pub fn ifr_operations(input: &[u8]) -> nom8::IResult<&[u8], Vec<IfrOperation<'_>>> {
    // many1!(complete!(ifr_operation))
    let (input, v) = nom8::multi::many1(nom8::combinator::complete(ifr_operation)).parse(input)?;
    Ok((input, v))
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrOpcode {
    Form,
    Subtitle,
    Text,
    Graphic,
    OneOf,
    CheckBox,
    Numeric,
    Password,
    OneOfOption,
    SuppressIf,
    EndForm,
    Hidden,
    EndFormSet,
    FormSet,
    Ref,
    End,
    InconsistentIf,
    EqIdVal,
    EqIdId,
    EqIdList,
    And,
    Or,
    Not,
    EndIf,
    GrayOutIf,
    Date,
    Time,
    String,
    Label,
    SaveDefaults,
    RestoreDefaults,
    Banner,
    Inventory,
    EqVarVal,
    OrderedList,
    VarStore,
    VarStoreSelect,
    VarStoreSelectPair,
    True,
    False,
    Greater,
    GreaterEqual,
    OemDefined,
    Oem,
    NvAccessCommand,
    Unknown(u8),
}

impl From<u8> for IfrOpcode {
    fn from(n: u8) -> IfrOpcode {
        match n {
            0x01 => IfrOpcode::Form,
            0x02 => IfrOpcode::Subtitle,
            0x03 => IfrOpcode::Text,
            0x04 => IfrOpcode::Graphic,
            0x05 => IfrOpcode::OneOf,
            0x06 => IfrOpcode::CheckBox,
            0x07 => IfrOpcode::Numeric,
            0x08 => IfrOpcode::Password,
            0x09 => IfrOpcode::OneOfOption,
            0x0A => IfrOpcode::SuppressIf,
            0x0B => IfrOpcode::EndForm,
            0x0C => IfrOpcode::Hidden,
            0x0D => IfrOpcode::EndFormSet,
            0x0E => IfrOpcode::FormSet,
            0x0F => IfrOpcode::Ref,
            0x10 => IfrOpcode::End,
            0x11 => IfrOpcode::InconsistentIf,
            0x12 => IfrOpcode::EqIdVal,
            0x13 => IfrOpcode::EqIdId,
            0x14 => IfrOpcode::EqIdList,
            0x15 => IfrOpcode::And,
            0x16 => IfrOpcode::Or,
            0x17 => IfrOpcode::Not,
            0x18 => IfrOpcode::EndIf,
            0x19 => IfrOpcode::GrayOutIf,
            0x1A => IfrOpcode::Date,
            0x1B => IfrOpcode::Time,
            0x1C => IfrOpcode::String,
            0x1D => IfrOpcode::Label,
            0x1E => IfrOpcode::SaveDefaults,
            0x1F => IfrOpcode::RestoreDefaults,
            0x20 => IfrOpcode::Banner,
            0x21 => IfrOpcode::Inventory,
            0x22 => IfrOpcode::EqVarVal,
            0x23 => IfrOpcode::OrderedList,
            0x24 => IfrOpcode::VarStore,
            0x25 => IfrOpcode::VarStoreSelect,
            0x26 => IfrOpcode::VarStoreSelectPair,
            0x27 => IfrOpcode::True,
            0x28 => IfrOpcode::False,
            0x29 => IfrOpcode::Greater,
            0x2A => IfrOpcode::GreaterEqual,
            0x2B => IfrOpcode::OemDefined,
            0xFE => IfrOpcode::Oem,
            0xFF => IfrOpcode::NvAccessCommand,
            _ => IfrOpcode::Unknown(n),
        }
    }
}

impl From<IfrOpcode> for u8 {
    fn from(val: IfrOpcode) -> Self {
        match val {
            IfrOpcode::Form => 0x01,
            IfrOpcode::Subtitle => 0x02,
            IfrOpcode::Text => 0x03,
            IfrOpcode::Graphic => 0x04,
            IfrOpcode::OneOf => 0x05,
            IfrOpcode::CheckBox => 0x06,
            IfrOpcode::Numeric => 0x07,
            IfrOpcode::Password => 0x08,
            IfrOpcode::OneOfOption => 0x09,
            IfrOpcode::SuppressIf => 0x0A,
            IfrOpcode::EndForm => 0x0B,
            IfrOpcode::Hidden => 0x0C,
            IfrOpcode::EndFormSet => 0x0D,
            IfrOpcode::FormSet => 0x0E,
            IfrOpcode::Ref => 0x0F,
            IfrOpcode::End => 0x10,
            IfrOpcode::InconsistentIf => 0x11,
            IfrOpcode::EqIdVal => 0x12,
            IfrOpcode::EqIdId => 0x13,
            IfrOpcode::EqIdList => 0x14,
            IfrOpcode::And => 0x15,
            IfrOpcode::Or => 0x16,
            IfrOpcode::Not => 0x17,
            IfrOpcode::EndIf => 0x18,
            IfrOpcode::GrayOutIf => 0x19,
            IfrOpcode::Date => 0x1A,
            IfrOpcode::Time => 0x1B,
            IfrOpcode::String => 0x1C,
            IfrOpcode::Label => 0x1D,
            IfrOpcode::SaveDefaults => 0x1E,
            IfrOpcode::RestoreDefaults => 0x1F,
            IfrOpcode::Banner => 0x20,
            IfrOpcode::Inventory => 0x21,
            IfrOpcode::EqVarVal => 0x22,
            IfrOpcode::OrderedList => 0x23,
            IfrOpcode::VarStore => 0x24,
            IfrOpcode::VarStoreSelect => 0x25,
            IfrOpcode::VarStoreSelectPair => 0x26,
            IfrOpcode::True => 0x27,
            IfrOpcode::False => 0x28,
            IfrOpcode::Greater => 0x29,
            IfrOpcode::GreaterEqual => 0x2A,
            IfrOpcode::OemDefined => 0x2B,
            IfrOpcode::Oem => 0xFE,
            IfrOpcode::NvAccessCommand => 0xFF,
            IfrOpcode::Unknown(m) => m,
        }
    }
}

impl fmt::Display for IfrOperation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let opcode: u8 = self.OpCode.into();

        write!(
            f,
            "{{ {:02X} {:02X}",
            opcode,
            self.Length,
        )
        .unwrap();

        if let Some(bytes) = self.Data {
            for byte in bytes {
                write!(
                    f,
                    " {byte:02X}"
                )
                .unwrap();
            }
        }

        write!(f, " }}")
    }
}


//
//0x01 => IfrOpcode::Form
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrForm {
    pub FormId: u16,
    pub TitleStringId: u16,
}

pub fn ifr_form(input: &[u8]) -> nom8::IResult<&[u8], IfrForm> {
    let (input, fid) = nom8::number::complete::le_u16(input)?;
    let (input, tsid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrForm {
        FormId: fid,
        TitleStringId: tsid,
    }))
}

//
//0x02 => IfrOpcode::Subtitle
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSubtitle {
    pub SubtitleStringId: u16,
}

pub fn ifr_subtitle(input: &[u8]) -> nom8::IResult<&[u8], IfrSubtitle> {
    let (input, s) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrSubtitle {
        SubtitleStringId: s,
    }))
}

//
//0x03 => IfrOpcode::Text
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrText {
    pub HelpStringId: u16,
    pub TextStringId: u16,
    pub TextTwoStringId: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_text(input: &[u8]) -> nom8::IResult<&[u8], IfrText> {
    // Spec layout (Framework HII v0.92): Help u16, Text u16, TextTwo u16,
    // Flags u8, Key u16. Real firmware also emits a short len-6 variant
    // carrying only Help+Text (D7, empirically confirmed on 4,386 corpus ops;
    // judge ruling 2026-12-28 "fix everything"). Fields are read in spec order
    // and parsing stops at the first field that does not fully fit (prefix
    // semantics); tail fields default to 0 and are only meaningful when the
    // consumed byte count covers them (callers check rest length).
    let (mut rest, h) = nom8::number::complete::le_u16(input)?;
    let (r, t) = nom8::number::complete::le_u16(rest)?;
    rest = r;
    let mut t2 = 0u16;
    let mut f = 0u8;
    let mut k = 0u16;
    if rest.len() >= 2 {
        let (r, v) = nom8::number::complete::le_u16(rest)?;
        rest = r;
        t2 = v;
        if !rest.is_empty() {
            let (r, v) = nom8::number::complete::le_u8(rest)?;
            rest = r;
            f = v;
            if rest.len() >= 2 {
                let (r, v) = nom8::number::complete::le_u16(rest)?;
                rest = r;
                k = v;
            }
        }
    }
    Ok((rest, IfrText {
        HelpStringId: h,
        TextStringId: t,
        TextTwoStringId: t2,
        Flags: f,
        Key: k,
    }))
}

//0x04 => IfrOpcode::Graphic

//
//0x05 => IfrOpcode::OneOf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOneOf {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
}

pub fn ifr_one_of(input: &[u8]) -> nom8::IResult<&[u8], IfrOneOf> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrOneOf {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
    }))
}

//
//0x06 => IfrOpcode::CheckBox
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrCheckBox {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_check_box(input: &[u8]) -> nom8::IResult<&[u8], IfrCheckBox> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrCheckBox {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
    }))
}

//
//0x07 => IfrOpcode::Numeric
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrNumeric {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
    pub Min: u16,
    pub Max: u16,
    pub Step: u16,
    pub Default: u16,
}

pub fn ifr_numeric(input: &[u8]) -> nom8::IResult<&[u8], IfrNumeric> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    let (input, min) = nom8::number::complete::le_u16(input)?;
    let (input, max) = nom8::number::complete::le_u16(input)?;
    let (input, step) = nom8::number::complete::le_u16(input)?;
    let (input, def) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrNumeric {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
        Min: min,
        Max: max,
        Step: step,
        Default: def,
    }))
}

//
//0x08 => IfrOpcode::Password
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrPassword {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
    pub MinSize: u8,
    pub MaxSize: u8,
    pub Encoding: u16,
}

pub fn ifr_password(input: &[u8]) -> nom8::IResult<&[u8], IfrPassword> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    let (input, ms) = nom8::number::complete::le_u8(input)?;
    let (input, xs) = nom8::number::complete::le_u8(input)?;
    let (input, e) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrPassword {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
        MinSize: ms,
        MaxSize: xs,
        Encoding: e,
    }))
}

//
//0x09 => IfrOpcode::OneOfOption
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOneOfOption {
    pub OptionStringId: u16,
    pub Value: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_one_of_option(input: &[u8]) -> nom8::IResult<&[u8], IfrOneOfOption> {
    let (input, osid) = nom8::number::complete::le_u16(input)?;
    let (input, val) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrOneOfOption {
        OptionStringId: osid,
        Value: val,
        Flags: f,
        Key: k,
    }))
}

//
//0x0A => IfrOpcode::SuppressIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSuppressIf {
    pub Flags: u8,
}

pub fn ifr_supress_if(input: &[u8]) -> nom8::IResult<&[u8], IfrSuppressIf> {
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrSuppressIf {
        Flags: f,
    }))
}

//0x0B => IfrOpcode::EndForm

//
//0x0C => IfrOpcode::Hidden
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrHidden {
    pub Value: u16,
    pub Key: u16,
}

pub fn ifr_hidden(input: &[u8]) -> nom8::IResult<&[u8], IfrHidden> {
    let (input, val) = nom8::number::complete::le_u16(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrHidden { Value: val, Key: k }))
}

//0x0D => IfrOpcode::EndFormSet

//
//0x0E => IfrOpcode::FormSet
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrFormSet {
    pub Guid: Guid,
    pub TitleStringId: u16,
    pub HelpStringId: u16,
    pub CallbackHandle: u64,
    pub Class: u16,
    pub SubClass: u16,
    pub NvDataSize: u16,
}

pub fn ifr_form_set(input: &[u8]) -> nom8::IResult<&[u8], IfrFormSet> {
    let (input, mg) = guid(input)?;
    let (input, tsid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, ch) = nom8::number::complete::le_u64(input)?;
    let (input, c) = nom8::number::complete::le_u16(input)?;
    let (input, sc) = nom8::number::complete::le_u16(input)?;
    let (input, nvds) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrFormSet {
        Guid: mg,
        TitleStringId: tsid,
        HelpStringId: hsid,
        CallbackHandle: ch,
        Class: c,
        SubClass: sc,
        NvDataSize: nvds,
    }))
}

//
//0x0F => IfrOpcode::Ref
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRef {
    pub FormId: u16,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_ref(input: &[u8]) -> nom8::IResult<&[u8], IfrRef> {
    let (input, fid) = nom8::number::complete::le_u16(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrRef {
        FormId: fid,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
    }))
}

//0x10 => IfrOpcode::End

//
//0x11 => IfrOpcode::InconsistentIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrInconsistentIf {
    pub PopupStringId: u16,
    pub Flags: u8,
}

pub fn ifr_inconsistent_if(input: &[u8]) -> nom8::IResult<&[u8], IfrInconsistentIf> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrInconsistentIf {
        PopupStringId: psid,
        Flags: f,
    }))
}

//
//0x12 => IfrOpcode::EqIdVal
//
/// `Width` is `Some` when the shipped-firmware layout was used
/// (qid u16 + width u8 + value u16, op len 7 — 298,226 corpus ops, zero len-6
/// sightings) and `None` for the draft-spec layout (qid u16 + value u16,
/// op len 6, never seen in real data).
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdVal {
    pub QuestionId: u16,
    pub Width: Option<u8>,
    pub Value: u16,
}

fn eqidval_real(input: &[u8]) -> nom8::IResult<&[u8], (u16, u8, u16)> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, val) = nom8::number::complete::le_u16(input)?;
    Ok((input, (qid, w, val)))
}

fn eqidval_spec(input: &[u8]) -> nom8::IResult<&[u8], (u16, u16)> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, val) = nom8::number::complete::le_u16(input)?;
    Ok((input, (qid, val)))
}

pub fn ifr_eq_id_val(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdVal> {
    // Judge ruling 2026-12-28 ("fix everything, make the never-seen stuff
    // according to the spec"): accept BOTH the shipped-firmware layout (Width
    // present, confirmed on 298,226 real ops — the pre-fix parser misread the
    // value in 100% of them) and the draft-spec layout (no Width, never seen
    // in real data). The layouts consume 5 vs 4 bytes, so exact consumption
    // disambiguates them; over-long/malformed input falls back to the real
    // layout with the rest left over (pre-fix leniency), then the spec layout,
    // then a clean error. No panics on any input.
    if let Ok((rest, (qid, w, val))) = eqidval_real(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdVal {
                QuestionId: qid,
                Width: Some(w),
                Value: val,
            }));
        }
    }
    if let Ok((rest, (qid, val))) = eqidval_spec(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdVal {
                QuestionId: qid,
                Width: None,
                Value: val,
            }));
        }
    }
    if let Ok((rest, (qid, w, val))) = eqidval_real(input) {
        return Ok((rest, IfrEqIdVal {
            QuestionId: qid,
            Width: Some(w),
            Value: val,
        }));
    }
    let (rest, (qid, val)) = eqidval_spec(input)?;
    Ok((rest, IfrEqIdVal {
        QuestionId: qid,
        Width: None,
        Value: val,
    }))
}

//
//0x13 => IfrOpcode::EqIdId
//
/// `Width` is `Some` for the shipped-firmware layout (qid1 u16 + width u8 +
/// qid2 u16, op len 7 — 5,244 corpus ops) and `None` for the draft-spec layout
/// (qid1 u16 + qid2 u16, op len 6, never seen in real data).
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdId {
    pub QuestionId1: u16,
    pub Width: Option<u8>,
    pub QuestionId2: u16,
}

fn eqidid_real(input: &[u8]) -> nom8::IResult<&[u8], (u16, u8, u16)> {
    let (input, qid1) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, qid2) = nom8::number::complete::le_u16(input)?;
    Ok((input, (qid1, w, qid2)))
}

fn eqidid_spec(input: &[u8]) -> nom8::IResult<&[u8], (u16, u16)> {
    let (input, qid1) = nom8::number::complete::le_u16(input)?;
    let (input, qid2) = nom8::number::complete::le_u16(input)?;
    Ok((input, (qid1, qid2)))
}

pub fn ifr_eq_id_id(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdId> {
    // Same dual-layout ruling as ifr_eq_id_val: real layout consumes 5 bytes,
    // spec layout 4; exact consumption disambiguates, then fallbacks.
    if let Ok((rest, (qid1, w, qid2))) = eqidid_real(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdId {
                QuestionId1: qid1,
                Width: Some(w),
                QuestionId2: qid2,
            }));
        }
    }
    if let Ok((rest, (qid1, qid2))) = eqidid_spec(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdId {
                QuestionId1: qid1,
                Width: None,
                QuestionId2: qid2,
            }));
        }
    }
    if let Ok((rest, (qid1, w, qid2))) = eqidid_real(input) {
        return Ok((rest, IfrEqIdId {
            QuestionId1: qid1,
            Width: Some(w),
            QuestionId2: qid2,
        }));
    }
    let (rest, (qid1, qid2)) = eqidid_spec(input)?;
    Ok((rest, IfrEqIdId {
        QuestionId1: qid1,
        Width: None,
        QuestionId2: qid2,
    }))
}

//
//0x14 => IfrOpcode::EqIdList
//
/// `Width` is `Some` for the shipped-firmware layout (qid u16 + width u8 +
/// listlen u16 + values, consumes 5+2N bytes = odd — 15,869+560 corpus ops,
/// all odd op lengths) and `None` for the draft-spec layout (qid u16 +
/// listlen u16 + values, consumes 4+2N = even, never seen in real data).
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdList {
    pub QuestionId: u16,
    pub Width: Option<u8>,
    pub ListLength: u16,
    pub List: Vec<u16>,
}

fn eqidlist_real(input: &[u8]) -> nom8::IResult<&[u8], (u16, u8, u16, Vec<u16>)> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, len) = nom8::number::complete::le_u16(input)?;
    let (input, l) = nom8::multi::count(nom8::number::complete::le_u16, len as usize).parse(input)?;
    Ok((input, (qid, w, len, l)))
}

fn eqidlist_spec(input: &[u8]) -> nom8::IResult<&[u8], (u16, u16, Vec<u16>)> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, len) = nom8::number::complete::le_u16(input)?;
    let (input, l) = nom8::multi::count(nom8::number::complete::le_u16, len as usize).parse(input)?;
    Ok((input, (qid, len, l)))
}

pub fn ifr_eq_id_list(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdList> {
    // Judge ruling 2026-12-28: accept both layouts. The real layout consumes
    // 5+2N bytes (odd) and the spec layout 4+2N (even), so at most one can
    // consume the input exactly — exact consumption disambiguates; then the
    // same fallback chain as ifr_eq_id_val. Op data is at most 253 bytes
    // (u8 Length), so the count parsers are always bounded.
    if let Ok((rest, (qid, w, len, l))) = eqidlist_real(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdList {
                QuestionId: qid,
                Width: Some(w),
                ListLength: len,
                List: l,
            }));
        }
    }
    if let Ok((rest, (qid, len, l))) = eqidlist_spec(input) {
        if rest.is_empty() {
            return Ok((rest, IfrEqIdList {
                QuestionId: qid,
                Width: None,
                ListLength: len,
                List: l,
            }));
        }
    }
    if let Ok((rest, (qid, w, len, l))) = eqidlist_real(input) {
        return Ok((rest, IfrEqIdList {
            QuestionId: qid,
            Width: Some(w),
            ListLength: len,
            List: l,
        }));
    }
    let (rest, (qid, len, l)) = eqidlist_spec(input)?;
    Ok((rest, IfrEqIdList {
        QuestionId: qid,
        Width: None,
        ListLength: len,
        List: l,
    }))
}

//0x15 => IfrOpcode::And
//0x16 => IfrOpcode::Or
//0x17 => IfrOpcode::Not
//0x18 => IfrOpcode::EndIf

//
//0x19 => IfrOpcode::GrayOutIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrGrayOutIf {
    pub Flags: u8,
}

pub fn ifr_grayout_if(input: &[u8]) -> nom8::IResult<&[u8], IfrGrayOutIf> {
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrGrayOutIf {
        Flags: f,
    }))
}

//
//0x1A => IfrOpcode::Date
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrDate {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
    pub Min: u16,
    pub Max: u16,
    pub Step: u16,
    pub Default: u16,
}

pub fn ifr_date(input: &[u8]) -> nom8::IResult<&[u8], IfrDate> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    let (input, min) = nom8::number::complete::le_u16(input)?;
    let (input, max) = nom8::number::complete::le_u16(input)?;
    let (input, step) = nom8::number::complete::le_u16(input)?;
    let (input, def) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrDate {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
        Min: min,
        Max: max,
        Step: step,
        Default: def,
    }))
}

//
//0x1B => IfrOpcode::Time
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrTime {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
    pub Min: u16,
    pub Max: u16,
    pub Step: u16,
    pub Default: u16,
}

pub fn ifr_time(input: &[u8]) -> nom8::IResult<&[u8], IfrTime> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    let (input, min) = nom8::number::complete::le_u16(input)?;
    let (input, max) = nom8::number::complete::le_u16(input)?;
    let (input, step) = nom8::number::complete::le_u16(input)?;
    let (input, def) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrTime {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
        Min: min,
        Max: max,
        Step: step,
        Default: def,
    }))
}

//
//0x1C => IfrOpcode::String
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrString {
    pub QuestionId: u16,
    pub Width: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
    pub MinSize: u8,
    pub MaxSize: u8,
}

pub fn ifr_string(input: &[u8]) -> nom8::IResult<&[u8], IfrString> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, w) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    let (input, ms) = nom8::number::complete::le_u8(input)?;
    let (input, xs) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrString {
        QuestionId: qid,
        Width: w,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
        MinSize: ms,
        MaxSize: xs,
    }))
}

//
//0x1D => IfrOpcode::Label
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrLabel {
    pub LabelId: u16,
}

pub fn ifr_label(input: &[u8]) -> nom8::IResult<&[u8], IfrLabel> {
    let (input, l) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrLabel {
        LabelId: l,
    }))
}

//
//0x1E => IfrOpcode::SaveDefaults
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSaveDefaults {
    pub FormId: u16,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_save_defaults(input: &[u8]) -> nom8::IResult<&[u8], IfrSaveDefaults> {
    let (input, fid) = nom8::number::complete::le_u16(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrSaveDefaults {
        FormId: fid,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
    }))
}

//
//0x1F => IfrOpcode::RestoreDefaults
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRestoreDefaults {
    pub FormId: u16,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
    pub Key: u16,
}

pub fn ifr_restore_defaults(input: &[u8]) -> nom8::IResult<&[u8], IfrRestoreDefaults> {
    let (input, fid) = nom8::number::complete::le_u16(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, k) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrRestoreDefaults {
        FormId: fid,
        PromptStringId: psid,
        HelpStringId: hsid,
        Flags: f,
        Key: k,
    }))
}

//
//0x20 => IfrOpcode::Banner
//
pub struct IfrBanner {
    pub TitleStringId: u16,
    pub LineNumber: u16,
    pub Alignment: u8,
}

pub fn ifr_banner(input: &[u8]) -> nom8::IResult<&[u8], IfrBanner> {
    let (input, tsid) = nom8::number::complete::le_u16(input)?;
    let (input, ln) = nom8::number::complete::le_u16(input)?;
    let (input, a) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrBanner {
        TitleStringId: tsid,
        LineNumber: ln,
        Alignment: a,
    }))
}

//
//0x21 => IfrOpcode::Inventory
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrInventory {
    pub HelpStringId: u16,
    pub TextStringId: u16,
    pub TextTwoStringId: u16,
}

pub fn ifr_inventory(input: &[u8]) -> nom8::IResult<&[u8], IfrInventory> {
    let (input, h) = nom8::number::complete::le_u16(input)?;
    let (input, t) = nom8::number::complete::le_u16(input)?;
    let (input, t2) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrInventory {
        HelpStringId: h,
        TextStringId: t,
        TextTwoStringId: t2,
    }))
}

//
//0x22 => IfrOpcode::EqVarVal
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqVarVal {
    pub VariableId: u16,
    pub Value: u16,
}

pub fn ifr_eq_var_val(input: &[u8]) -> nom8::IResult<&[u8], IfrEqVarVal> {
    let (input, var) = nom8::number::complete::le_u16(input)?;
    let (input, val) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrEqVarVal {
        VariableId: var,
        Value: val,
    }))
}

//
//0x23 => IfrOpcode::OrderedList
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOrderedList {
    pub QuestionId: u16,
    pub MaxEntries: u8,
    pub PromptStringId: u16,
    pub HelpStringId: u16,
}

pub fn ifr_ordered_list(input: &[u8]) -> nom8::IResult<&[u8], IfrOrderedList> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, me) = nom8::number::complete::le_u8(input)?;
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrOrderedList {
        QuestionId: qid,
        MaxEntries: me,
        PromptStringId: psid,
        HelpStringId: hsid,
    }))
}

//
//0x24 => IfrOpcode::VarStore
//
pub fn ascii_string(input: &[u8]) -> nom8::IResult<&[u8], Vec<u8>> {
    let (input, (mut v, n)) = nom8::multi::many_till(
        nom8::number::complete::le_u8,
        nom8::combinator::verify(nom8::number::complete::le_u8, |n: &u8| *n == 0),
    ).parse(input)?;
    v.push(n);
    Ok((input, v))
}

pub fn string_ascii(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, s) = ascii_string(input)?;
    Ok((input, String::from_utf8_lossy(&s[..s.len() - 1]).to_string()))
}

#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStore {
    pub Guid: Guid,
    pub VarStoreId: u16,
    pub Size: u16,
    pub Name: String,
}

pub fn ifr_var_store(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStore> {
    let (input, g) = guid(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, size) = nom8::number::complete::le_u16(input)?;
    let (input, name) = string_ascii(input)?;
    Ok((input, IfrVarStore {
        Guid: g,
        VarStoreId: vsid,
        Size: size,
        Name: name,
    }))
}

//
//0x25 => IfrOpcode::VarStoreSelect
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStoreSelect {
    pub VarStoreId: u16,
}

pub fn ifr_var_store_select(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStoreSelect> {
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrVarStoreSelect { VarStoreId: vsid }))
}

//
//0x26 => IfrOpcode::VarStoreSelectPair
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStoreSelectPair {
    pub VarStoreId: u16,
    pub SecondaryVarStoreId: u16,
}

pub fn ifr_var_store_select_pair(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStoreSelectPair> {
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid2) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrVarStoreSelectPair {
        VarStoreId: vsid,
        SecondaryVarStoreId: vsid2,
    }))
}

//0x27 => IfrOpcode::True
//0x28 => IfrOpcode::False
//0x29 => IfrOpcode::Greater
//0x2A => IfrOpcode::GreaterEqual
//0x2B => IfrOpcode::OemDefined
//0xFE => IfrOpcode::Oem
//0xFF => IfrOpcode::NvAccessCommand

// Phase 1: framework string map + language detection moved out of main.rs
pub fn string_map_and_language(pkg: &HiiStringPackage) -> (HashMap<u16, String>, String) {
    let mut string_id_map = HashMap::new(); // Map of StringIds to strings
    let mut language = String::from("Invalid");
    // EFI_STRING_ID is UINT16 (UEFI 2.11) and StringIdCurrent wraps as in EDK2.
    // Judge ruling ("as the spec mandates", panel R1 note): make that UINT16 wrap
    // explicit with a wrapping counter instead of an implicit `index as u16` cast.
    // Numerically identical for every input; packages beyond 65,535 strings are
    // outside the spec's representable id space, so ids alias by design of the type.
    let mut current_string_index: u16 = 0;
    for (index, string) in pkg.Strings.iter().enumerate() {
        // This will always work in a properly formatted string package
        if pkg.StringPointers[index]
            == pkg.LanguageNameStringOffset
        {
            language = pkg.Strings[index].clone();
        }

        string_id_map.insert(current_string_index, string.clone());
        current_string_index = current_string_index.wrapping_add(1);
    }

    (string_id_map, language)
}

/// Task 3 ruling: same helper as uefi_parser's IfrOperation::data_or_empty, for the framework type.
impl<'a> IfrOperation<'a> {
    pub fn data_or_empty(&self) -> &'a [u8] {
        self.Data.unwrap_or(&[])
    }
}

#[cfg(test)]
mod fw_tests {
    use super::*;

    #[test]
    fn zero_payload_op_data_is_empty_and_opcode_parsers_err_cleanly() {
        // len == 2 -> no payload; main.rs routes through data_or_empty().
        let (_, op) = ifr_operation(b"\x0e\x02").expect("zero-payload op parses");
        assert!(op.Data.is_none());
        assert_eq!(op.data_or_empty(), &[][..]);
        // Opcode parsers on that empty payload must return Err, never panic.
        assert!(ifr_form(op.data_or_empty()).is_err());
        assert!(ifr_form_set(op.data_or_empty()).is_err());
        assert!(ifr_var_store(op.data_or_empty()).is_err());
    }

    #[test]
    fn huge_nsp_string_package_is_rejected_cleanly() {
        // nsp = 0xFFFFFFFF with almost no input: fast, clean Err — no giant
        // pre-allocation, no panic, no hang (nom 8 count caps initial capacity).
        let mut data = vec![0x00; 8]; // lnso + plno
        data.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // nsp = 0xFFFFFFFF
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // attr
        data.extend_from_slice(&[0x00; 8]); // a little string-pointer data
        assert!(hii_string_package(&data).is_err());
    }

    #[test]
    fn form_candidate_len7_clean_err() {
        // len=7: header(6)+FormSet(1) leaves nothing for EndFormSet(2).
        // Old code: len - 6 - 1 - 2 underflowed (debug panic / release wrap).
        let data = [0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0E];
        assert!(hii_form_package_candidate(&data).is_err(),
            "len 7 must be a clean Err, not an underflow panic");
    }

    #[test]
    fn form_candidate_len8_clean_err() {
        let data = [0x08, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0E, 0x00];
        assert!(hii_form_package_candidate(&data).is_err(),
            "len 8 must be a clean Err, not an underflow panic");
    }

    #[test]
    fn form_candidate_valid_minimal_len9_parses() {
        // len=9: header(6) + FormSet opcode byte(1) + EndFormSet(2); skip = 0,
        // last two bytes 0x0D 0x02 == le_u16 0x020D (len 0x02, op 0x0D).
        let data = [0x09, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0E, 0x0D, 0x02];
        let (rest, cand) = hii_form_package_candidate(&data).expect("len 9 candidate parses");
        assert_eq!(cand.len(), 9);
        assert!(rest.is_empty());
    }
}

#[cfg(test)]
mod string_id_wrap_tests {
    use super::*;

    #[test]
    fn string_ids_wrap_explicitly_as_uint16() {
        // EFI_STRING_ID is UINT16 (UEFI 2.11); StringIdCurrent wraps as in EDK2.
        // Characterization test: must pass both before and after the explicit-wrap
        // hardening, proving the change is behavior-identical to the old `as u16` cast.
        let n = 65_537usize;
        let pkg = HiiStringPackage {
            LanguageNameStringOffset: 0,
            PrintableLanguageNameOffset: 0,
            NumStringPointers: n as u32,
            Attributes: 0,
            StringPointers: vec![0; n],
            Strings: (0..n).map(|i| i.to_string()).collect(),
        };
        let (map, language) = string_map_and_language(&pkg);
        let expected_old_formula: HashMap<u16, String> = pkg
            .Strings
            .iter()
            .enumerate()
            .map(|(i, s)| (i as u16, s.clone()))
            .collect();
        assert_eq!(map, expected_old_formula,
            "explicit wrapping counter must equal the old `index as u16` cast exactly");
        assert_eq!(map.len(), 65_536, "UINT16 id space is fully covered");
        assert_eq!(map.get(&0).map(|s| s.as_str()), Some("65536"),
            "index 65536 wraps to id 0 and overwrites index 0, as UINT16 mandates");
        assert_eq!(map.get(&1).map(|s| s.as_str()), Some("1"));
        assert_eq!(language, "65536", "language follows the last matching string");
    }
}

// 2026-12-28 real-firmware layout tests (D6/D7 fixes, judge ruling "fix everything").
// Evidence: verify/framework-spec-crosscheck.md — corpus arbitration over 7,184
// validated form packages (~500K ops). Phase-1 tests reference only the pre-fix
// API so they compile before the fix; Width assertions are added with the fix.
#[cfg(test)]
mod real_layout_tests {
    use super::*;

    #[test]
    fn eqidval_real_layout_value_is_correct() {
        // Real firmware layout (298,226 corpus ops, all op len 7):
        // qid u16 + width u8 + value u16. qid=0x1234, width=1, value=0x5678.
        let data = [0x34, 0x12, 0x01, 0x78, 0x56];
        let (rest, op) = ifr_eq_id_val(&data).expect("real-layout EqIdVal must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId, 0x1234);
        assert_eq!(op.Width, Some(1), "real layout carries the Width byte");
        assert_eq!(op.Value, 0x5678, "value must come from bytes 3..5, not 2..4");
    }

    #[test]
    fn eqidid_real_layout_qid2_is_correct() {
        // Real firmware layout (5,244 corpus ops, all op len 7):
        // qid1 u16 + width u8 + qid2 u16. qid1=1, width=2, qid2=0x1234.
        let data = [0x01, 0x00, 0x02, 0x34, 0x12];
        let (rest, op) = ifr_eq_id_id(&data).expect("real-layout EqIdId must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId1, 0x0001);
        assert_eq!(op.Width, Some(2), "real layout carries the Width byte");
        assert_eq!(op.QuestionId2, 0x1234, "qid2 must come from bytes 3..5, not 2..4");
    }

    #[test]
    fn eqidval_spec_layout_len4_parses() {
        // Draft-spec layout (never seen in real data): qid u16 + value u16 (op len 6).
        let data = [0x07, 0x00, 0x11, 0x11];
        let (rest, op) = ifr_eq_id_val(&data).expect("spec-layout EqIdVal must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId, 0x0007);
        assert_eq!(op.Width, None, "spec layout has no Width byte");
        assert_eq!(op.Value, 0x1111);
    }

    #[test]
    fn eqidid_spec_layout_len4_parses() {
        // Draft-spec layout: qid1 u16 + qid2 u16 (op len 6).
        let data = [0x01, 0x00, 0x02, 0x00];
        let (rest, op) = ifr_eq_id_id(&data).expect("spec-layout EqIdId must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId1, 0x0001);
        assert_eq!(op.Width, None, "spec layout has no Width byte");
        assert_eq!(op.QuestionId2, 0x0002);
    }

    #[test]
    fn eqidlist_real_layout_parses() {
        // Real layout (15,869+560 corpus ops, all odd op len = 7+2N):
        // qid=7, width=2, count=1, values=[0x1111]; op len 9.
        let data = [0x07, 0x00, 0x02, 0x01, 0x00, 0x11, 0x11];
        let (rest, op) = ifr_eq_id_list(&data).expect("real-layout EqIdList must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId, 0x0007);
        assert_eq!(op.Width, Some(2), "real layout carries the Width byte");
        assert_eq!(op.ListLength, 1);
        assert_eq!(op.List, vec![0x1111]);
    }

    #[test]
    fn eqidlist_spec_layout_parses() {
        // Draft-spec layout (never seen in real data): qid u16 + listlen u16 + values,
        // no width; op len 6+2N (even). qid=7, count=2, values=[0x1111,0x2222].
        let data = [0x07, 0x00, 0x02, 0x00, 0x11, 0x11, 0x22, 0x22];
        let (rest, op) = ifr_eq_id_list(&data).expect("spec-layout EqIdList must parse");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId, 0x0007);
        assert_eq!(op.Width, None, "spec layout has no Width byte");
        assert_eq!(op.ListLength, 2);
        assert_eq!(op.List, vec![0x1111, 0x2222]);
    }

    #[test]
    fn text_len6_short_variant_parses_help_and_text() {
        // Real firmware short Text variant (4,386 corpus ops, D7): Help u16 + Text u16
        // only (prefix of the spec TEXT layout Help,Text,TextTwo,Flags,Key).
        let data = [0x01, 0x00, 0x02, 0x00];
        let (rest, op) = ifr_text(&data).expect("len-6 Text must parse (D7)");
        assert!(rest.is_empty());
        assert_eq!(op.HelpStringId, 0x0001);
        assert_eq!(op.TextStringId, 0x0002);
        assert_eq!(op.TextTwoStringId, 0, "absent tail fields default to 0");
        assert_eq!(op.Flags, 0);
        assert_eq!(op.Key, 0);
    }

    #[test]
    fn text_len11_full_layout_characterization() {
        // help=1, text=2, texttwo=3, flags=0x04, key=0x0506 (68,078 corpus ops).
        let data = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x06, 0x05];
        let (rest, op) = ifr_text(&data).expect("full Text must parse");
        assert!(rest.is_empty());
        assert_eq!(op.HelpStringId, 1);
        assert_eq!(op.TextStringId, 2);
        assert_eq!(op.TextTwoStringId, 3);
        assert_eq!(op.Flags, 0x04);
        assert_eq!(op.Key, 0x0506);
    }

    #[test]
    fn text_too_short_still_clean_err() {
        assert!(ifr_text(&[0x01, 0x00]).is_err());
        assert!(ifr_text(&[]).is_err());
    }

    #[test]
    fn header_only_ops_parse_cleanly() {
        // Never seen in real data; Framework HII spec v0.92/v0.9 define only the
        // opcodes (no bodies) and the C++ original treats them header-only.
        for (byte, expect) in [
            (0x04u8, IfrOpcode::Graphic),
            (0x2B, IfrOpcode::OemDefined),
            (0xFE, IfrOpcode::Oem),
            (0xFF, IfrOpcode::NvAccessCommand),
        ] {
            let d = [byte, 0x02];
            let (rest, op) = ifr_operation(&d).expect("header-only op must parse");
            assert!(rest.is_empty());
            assert_eq!(op.OpCode, expect);
            assert!(op.Data.is_none());
        }
    }

    #[test]
    fn rare_ops_characterization() {
        // Layouts confirmed by real-data op lengths (crosscheck report §3) and the
        // C++ original structs; Framework HII spec v0.92 defines the VarStoreSelectPair
        // struct (VarId + SecondaryVarId) explicitly.
        // RestoreDefaults len 11 (3 corpus ops): formid+prompt+help+flags+key.
        let d = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x06, 0x05];
        let (rest, op) = ifr_restore_defaults(&d).expect("RestoreDefaults len 11");
        assert!(rest.is_empty());
        assert_eq!(op.FormId, 1);
        assert_eq!(op.PromptStringId, 2);
        assert_eq!(op.HelpStringId, 3);
        assert_eq!(op.Flags, 4);
        assert_eq!(op.Key, 0x0506);
        // Inventory len 8 (3 corpus ops): help+text+texttwo.
        let d = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00];
        let (rest, op) = ifr_inventory(&d).expect("Inventory len 8");
        assert!(rest.is_empty());
        assert_eq!(op.HelpStringId, 1);
        assert_eq!(op.TextStringId, 2);
        assert_eq!(op.TextTwoStringId, 3);
        // VarStoreSelectPair len 6 (254 corpus ops; spec v0.92 struct).
        let d = [0x01, 0x00, 0x02, 0x00];
        let (rest, op) = ifr_var_store_select_pair(&d).expect("VarStoreSelectPair len 6");
        assert!(rest.is_empty());
        assert_eq!(op.VarStoreId, 1);
        assert_eq!(op.SecondaryVarStoreId, 2);
        // VarStore with ASCII name: guid(16)+varid(2)+size(2)+name+NUL (corpus lens 28-44).
        let mut d = vec![0u8; 16];
        d.extend_from_slice(&[0x01, 0x00, 0x10, 0x00]); // varid=1, size=0x10
        d.extend_from_slice(b"SysSetup\x00");
        let (rest, op) = ifr_var_store(&d).expect("VarStore with name");
        assert!(rest.is_empty());
        assert_eq!(op.VarStoreId, 1);
        assert_eq!(op.Size, 0x10);
        assert_eq!(op.Name, "SysSetup");
        // EqVarVal len 6 (47,075 corpus ops).
        let d = [0x01, 0x00, 0x02, 0x00];
        let (rest, op) = ifr_eq_var_val(&d).expect("EqVarVal len 6");
        assert!(rest.is_empty());
        assert_eq!(op.VariableId, 1);
        assert_eq!(op.Value, 2);
        // OrderedList len 9 (1,852 corpus ops): qid+maxentries+prompt+help.
        let d = [0x01, 0x00, 0x08, 0x02, 0x00, 0x03, 0x00];
        let (rest, op) = ifr_ordered_list(&d).expect("OrderedList len 9");
        assert!(rest.is_empty());
        assert_eq!(op.QuestionId, 1);
        assert_eq!(op.MaxEntries, 8);
        assert_eq!(op.PromptStringId, 2);
        assert_eq!(op.HelpStringId, 3);
        // Label len 4, Banner len 7, Hidden len 6, SaveDefaults len 11 (12 corpus ops).
        let d = [0x05, 0x00];
        let (rest, op) = ifr_label(&d).expect("Label len 4");
        assert!(rest.is_empty());
        assert_eq!(op.LabelId, 5);
        let d = [0x01, 0x00, 0x02, 0x00, 0x03];
        let (rest, op) = ifr_banner(&d).expect("Banner len 7");
        assert!(rest.is_empty());
        assert_eq!(op.TitleStringId, 1);
        assert_eq!(op.LineNumber, 2);
        assert_eq!(op.Alignment, 3);
        let d = [0x01, 0x00, 0x02, 0x00];
        let (rest, op) = ifr_hidden(&d).expect("Hidden len 6");
        assert!(rest.is_empty());
        assert_eq!(op.Value, 1);
        assert_eq!(op.Key, 2);
        let d = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x06, 0x05];
        let (rest, op) = ifr_save_defaults(&d).expect("SaveDefaults len 11");
        assert!(rest.is_empty());
        assert_eq!(op.FormId, 1);
        assert_eq!(op.PromptStringId, 2);
        assert_eq!(op.HelpStringId, 3);
        assert_eq!(op.Flags, 4);
        assert_eq!(op.Key, 0x0506);
    }
}

#[cfg(test)]
mod phantom_ruling_tests {
    // Judge ruling 2026-12-28 "b - remove phantoms": framework string packages
    // must have sequential string pointers (real-data invariant verified on
    // 415/415 real packages by verify/check_pointer_frame.py: ptr[0] ==
    // 22+4*nsp package-relative, each pointer advancing by 2*chars+2) and the
    // parse must end at the package end (empty or zero-padding rest). Kills
    // phantoms parsed from x86 code / random data. RED watched pre-fix, GREEN
    // after.
    use super::*;

    fn pkg(nsp: u32, pointers: &[u32], strings: &[&str], tail: &[u8]) -> Vec<u8> {
        // Data layout (candidate[6..]): lnso, plno, nsp, attr, pointers, strings
        let mut v = Vec::new();
        v.extend_from_slice(&pointers[0].to_le_bytes()); // lnso == ptr[0]
        v.extend_from_slice(&0u32.to_le_bytes());       // plno
        v.extend_from_slice(&nsp.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());       // attr
        for p in pointers {
            v.extend_from_slice(&p.to_le_bytes());
        }
        for s in strings {
            for ch in s.chars() {
                v.extend_from_slice(&(ch as u16).to_le_bytes());
            }
            v.extend_from_slice(&0u16.to_le_bytes());
        }
        v.extend_from_slice(tail);
        v
    }

    #[test]
    fn accepts_sequential_pointers() {
        // nsp=2: strings start at package offset 22+8=30 (Data offset 24);
        // "A" = 4 bytes -> ptr[1] = 34; "BC" = 6 bytes -> end = 40 = Data len 34
        let data = pkg(2, &[30, 34], &["A", "BC"], &[]);
        let (rest, p) = hii_string_package(&data).expect("well-formed must parse");
        assert!(rest.is_empty());
        assert_eq!(p.Strings.len(), 2);
    }

    #[test]
    fn rejects_nonsequential_pointers() {
        let data = pkg(2, &[30, 999], &["A", "BC"], &[]);
        assert!(
            hii_string_package(&data).is_err(),
            "garbage pointers must be rejected"
        );
    }

    #[test]
    fn rejects_code_like_phantom() {
        // Mimics the x86-code phantom (image f2541673… @0x483A44): nsp read from
        // instruction bytes, pointers are code bytes far outside any package.
        let data = pkg(2, &[0x8b484024, 0x00a02484], &["A", "BC"], &[0x90; 32]);
        assert!(hii_string_package(&data).is_err());
    }

    #[test]
    fn rejects_nonzero_tail() {
        let data = pkg(2, &[30, 34], &["A", "BC"], &[0xAA, 0xBB]);
        assert!(
            hii_string_package(&data).is_err(),
            "parse must end at the package end (empty or zero padding)"
        );
    }

    #[test]
    fn accepts_zero_padding_tail() {
        let data = pkg(2, &[30, 34], &["A", "BC"], &[0, 0, 0, 0]);
        assert!(
            hii_string_package(&data).is_ok(),
            "zero padding after the last string is tolerated"
        );
    }
}

