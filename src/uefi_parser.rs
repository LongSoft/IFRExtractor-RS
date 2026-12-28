#![allow(non_snake_case)]
#![allow(deprecated)]
use std::collections::HashMap;

extern crate nom8;

use std::fmt;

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
    // count_fixed!(u8, le_u8, 8): exactly 8 bytes as [u8; 8]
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
    pub Length: u32, // 24 bits
    pub Type: HiiPackageType,
    pub Data: Option<&'a [u8]>,
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum HiiPackageType {
    Guid,
    Form,
    KeyboardLayout,
    Strings,
    Fonts,
    Images,
    SimpleFonts,
    DevicePath,
    End,
    System(u8),
    Unknown(u8),
}

impl From<u8> for HiiPackageType {
    fn from(n: u8) -> HiiPackageType {
        match n {
            0x01 => HiiPackageType::Guid,
            0x02 => HiiPackageType::Form,
            0x03 => HiiPackageType::KeyboardLayout,
            0x04 => HiiPackageType::Strings,
            0x05 => HiiPackageType::Fonts,
            0x06 => HiiPackageType::Images,
            0x07 => HiiPackageType::SimpleFonts,
            0x08 => HiiPackageType::DevicePath,
            0xDF => HiiPackageType::End,
            0xE0..=0xFF => HiiPackageType::System(n),
            _ => HiiPackageType::Unknown(n),
        }
    }
}

// Phase 2 module 1: package headers + string-package chain, ported to nom 8.
// Faithful port: same Ok/Err outcomes as the nom 4 originals; only error
// positions may differ. `use` items are module-level and valid mid-file.
use nom8::Parser;

fn verr<'a>(input: &'a [u8]) -> nom8::Err<nom8::error::Error<&'a [u8]>> {
    nom8::Err::Error(nom8::error::Error::new(input, nom8::error::ErrorKind::Verify))
}

pub fn hii_package(input: &[u8]) -> nom8::IResult<&[u8], HiiPackage<'_>> {
    let (input, len_raw) = nom8::number::complete::le_u32(input)?;
    let len = len_raw & 0x00FF_FFFF;
    if len < 4 {
        return Err(verr(input));
    }
    let typ = ((len_raw & 0xFF00_0000) >> 24) as u8;
    let (input, data) = if len > 4 {
        let (i, d) = nom8::bytes::complete::take((len - 4) as usize).parse(input)?;
        (i, Some(d))
    } else {
        (input, None)
    };
    Ok((input, HiiPackage {
        Length: len,
        Type: HiiPackageType::from(typ),
        Data: data,
    }))
}

pub fn hii_string_package_candidate(input: &[u8]) -> nom8::IResult<&[u8], &[u8]> {
    let (_, len) = nom8::combinator::peek(hii_string_package_candidate_helper).parse(input)?;
    nom8::bytes::complete::take(len).parse(input)
}

fn hii_string_package_candidate_helper(input: &[u8]) -> nom8::IResult<&[u8], usize> {
    let (input, len_raw) = nom8::number::complete::le_u32(input)?;
    let len = len_raw & 0x00FF_FFFF;
    if len <= 0x04 + 0x34 {
        return Err(verr(input));
    }
    if len_raw & 0xFF00_0000 != 0x0400_0000 {
        return Err(verr(input));
    }
    let (input, hs) = nom8::number::complete::le_u32(input)?;
    if hs != 0x34 {
        return Err(verr(input));
    }
    // Judge ruling 2026-12-28 "b - remove phantoms": StringInfoOffset must
    // equal HdrSize (EDK2 generator invariant; verified on real packages —
    // verify/check_pointer_frame.py and the framework arbitration found every
    // real package with sio == hs == 0x34).
    let (input, sio) = nom8::number::complete::le_u32(input)?;
    if sio != hs {
        return Err(verr(input));
    }
    // …and the language bytes must be printable ASCII (spec: CHAR8[]
    // null-terminated language string). This kills the phantom class whose
    // "language" is string-data mojibake (CJK UCS2 content matching the old
    // weak signature — verify/scan-loop-skipwalk-evidence.md).
    let (input, _lw) = nom8::bytes::complete::take(32usize).parse(input)?; // LanguageWindow[16]
    let (input, _ln) = nom8::number::complete::le_u16(input)?; // LanguageName
    let lang_len = (hs - 0x2F) as usize; // hs == 0x34 verified above
    let (input, lang) = nom8::bytes::complete::take(lang_len).parse(input)?;
    if !lang.iter().all(|&b| (0x20..=0x7Eu8).contains(&b)) {
        return Err(verr(input));
    }
    // Reposition to len-2 for the existing tail check (currently at
    // 46 + lang_len from the candidate start).
    let skip = match len.checked_sub(2 + 46 + lang_len as u32) {
        Some(v) => v as usize,
        None => return Err(verr(input)),
    };
    let (input, _) = nom8::bytes::complete::take(skip).parse(input)?;
    let (input, tail) = nom8::number::complete::le_u16(input)?;
    if tail != 0 {
        return Err(verr(input));
    }
    Ok((input, len as usize))
}

pub fn hii_form_package_candidate(input: &[u8]) -> nom8::IResult<&[u8], &[u8]> {
    let (_, len) = nom8::combinator::peek(hii_form_package_candidate_helper).parse(input)?;
    nom8::bytes::complete::take(len).parse(input)
}

fn hii_form_package_candidate_helper(input: &[u8]) -> nom8::IResult<&[u8], usize> {
    let (input, len_raw) = nom8::number::complete::le_u32(input)?;
    let len = len_raw & 0x00FF_FFFF;
    if len <= 0x4 {
        return Err(verr(input));
    }
    if len_raw & 0xFF00_0000 != 0x0200_0000 {
        return Err(verr(input));
    }
    let (input, op) = nom8::number::complete::le_u8(input)?;
    if op != 0x0E {
        return Err(verr(input));
    }
    // Task 6 fix (RED: task6_tests form_candidate_len5/len6): checked
    // subtraction. The old arithmetic verified only len > 4, so len 5/6
    // underflowed (debug panic / release wrap, finding 2). A form package
    // shorter than header(4) + FormSet op(1) + End(2) cannot be valid
    // (UEFI 2.11 §33.3.5.2 package Length, §33.3.8.3 op header), so reject
    // cleanly. Release behavior is unchanged (wrap already yielded clean Err).
    let skip = match len.checked_sub(0x04 + 0x01 + 0x02) {
        Some(v) => v,
        None => return Err(verr(input)),
    };
    let (input, _) = nom8::bytes::complete::take(skip as usize).parse(input)?;
    let (input, tail) = nom8::number::complete::le_u16(input)?;
    if tail != 0x0229 {
        return Err(verr(input));
    }
    Ok((input, len as usize))
}

#[derive(Debug, PartialEq, Eq)]
pub struct HiiStringPackage<'a> {
    pub HdrSize: u32,
    pub StringInfoOffset: u32,
    pub LanguageWindow: [u16; 16], // UCS2 string
    pub LanguageName: u16,
    pub Language: String,
    pub Data: &'a [u8],
}

use std::convert::TryInto;

pub fn hii_string_package(input: &[u8]) -> nom8::IResult<&[u8], HiiStringPackage<'_>> {
    let (input, hs) = nom8::number::complete::le_u32(input)?;
    if hs != 0x34 {
        return Err(verr(input));
    }
    let (input, sio) = nom8::number::complete::le_u32(input)?;
    let (input, lw_vec) = nom8::multi::count(nom8::number::complete::le_u16, 16).parse(input)?;
    let lw: [u16; 16] = match lw_vec.try_into() {
        Ok(v) => v,
        Err(_) => return Err(verr(input)),
    };
    let (input, ln) = nom8::number::complete::le_u16(input)?;
    let (input, lg) = nom8::bytes::complete::take((hs - 0x2F) as usize).parse(input)?;
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    let d = input;
    Ok((&d[d.len()..], HiiStringPackage {
        HdrSize: hs,
        StringInfoOffset: sio,
        LanguageWindow: lw,
        LanguageName: ln,
        Language: String::from_utf8_lossy(lg).to_string(),
        Data: d,
    }))
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum HiiSibtType {
    End,
    StringScsu,
    StringScsuFont,
    StringsScsu,
    StringsScsuFont,
    StringUcs2,
    StringUcs2Font,
    StringsUcs2,
    StringsUcs2Font,
    Duplicate,
    Skip2,
    Skip1,
    Ext1,
    Ext2,
    Ext4,
    Unknown(u8),
}

impl From<u8> for HiiSibtType {
    fn from(n: u8) -> HiiSibtType {
        match n {
            0x00 => HiiSibtType::End,
            0x10 => HiiSibtType::StringScsu,
            0x11 => HiiSibtType::StringScsuFont,
            0x12 => HiiSibtType::StringsScsu,
            0x13 => HiiSibtType::StringsScsuFont,
            0x14 => HiiSibtType::StringUcs2,
            0x15 => HiiSibtType::StringUcs2Font,
            0x16 => HiiSibtType::StringsUcs2,
            0x17 => HiiSibtType::StringsUcs2Font,
            0x20 => HiiSibtType::Duplicate,
            0x21 => HiiSibtType::Skip2,
            0x22 => HiiSibtType::Skip1,
            0x30 => HiiSibtType::Ext1,
            0x31 => HiiSibtType::Ext2,
            0x32 => HiiSibtType::Ext4,
            _ => HiiSibtType::Unknown(n),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HiiSibtBlock<'a> {
    pub Type: HiiSibtType,
    pub Data: Option<&'a [u8]>,
}

impl<'a> HiiSibtBlock<'a> {
    /// Panic-free payload access (panel R1-F2 hardening, judge-approved).
    /// hii_sibt_block emits Some(Data) for every non-End block by construction;
    /// this helper keeps that invariant local instead of relying on every call
    /// site, so a future change cannot silently reintroduce an unwrap panic.
    pub fn data_or_empty(&self) -> &'a [u8] {
        self.Data.unwrap_or(&[])
    }
}

pub fn hii_sibt_blocks(input: &[u8]) -> nom8::IResult<&[u8], Vec<HiiSibtBlock<'_>>> {
    // Judge ruling 2026-12-28 "a - terminate at end": the walk terminates at
    // the first EFI_HII_SIBT_END block, per UEFI 2.11 §33.3.6.2 ("Processing
    // continues until an EFI_HII_SIBT_END block is found") and the in-image
    // Insyde HiiDatabaseDxe walk (disassembled from hiidb_pe.bin, walk at
    // vaddr 0xCDC0-0xD035: loop tail `test al,al; jne dispatch` falls through
    // to the END handler). This overrides the earlier continue-past-END
    // behavior (which matched the C++ original UEFI.cpp and the pristine nom4
    // baseline); the measured cost is recorded in
    // verify/scan-loop-skipwalk-evidence.md (526 real-text strings on image
    // 839c0737…, accepted per ruling).
    // Error semantics preserved from many1: Err when the first block fails,
    // partial-Ok (blocks so far) when a later block fails. No panics; a
    // zero-progress guard prevents any infinite loop.
    let mut blocks: Vec<HiiSibtBlock<'_>> = Vec::new();
    let mut rest = input;
    loop {
        match nom8::combinator::complete(hii_sibt_block).parse(rest) {
            Ok((r, block)) => {
                if r.len() == rest.len() {
                    return Err(verr(rest));
                }
                let is_end = matches!(block.Type, HiiSibtType::End);
                blocks.push(block);
                rest = r;
                if is_end {
                    break;
                }
            }
            Err(e) => {
                if blocks.is_empty() {
                    return Err(e);
                }
                break;
            }
        }
    }
    Ok((rest, blocks))
}

/// Phase 2 module 2: SIBT block parser ported to nom 8. `switch!` becomes `le_u8` + match.
/// Data is exactly the bytes consumed after the BlockType byte (UEFI 2.11 §33.3.6.2,
/// Table 33.17). Classified intended fixes (verify/classifications.json): 0x11/0x12/0x13
/// (§33.3.6.2.8-.10), 0x15/0x16/0x17 (§33.3.6.2.12-.14), the missing 0x13 arm (was a
/// duplicate 0x12), and the Ext1/2/4 arms (§33.3.6.2.3: Length is the WHOLE block size
/// per the spec text and EDK2 FindStringBlock, judge ruling; each Ext arm takes
/// Length-2-w payload bytes with a checked guard, so the stream advances exactly Length
/// bytes). Zero-count 0x12/0x16 panic-safety is covered by the sibt_zero12/16 fixtures.
pub fn hii_sibt_block(input: &[u8]) -> nom8::IResult<&[u8], HiiSibtBlock<'_>> {
    let (body, typ) = nom8::number::complete::le_u8(input)?;
    let block_type = HiiSibtType::from(typ);
    if typ == 0x00 {
        // End block: header only, no data (the old cond_with_error!(len > 0, ...) yielded None).
        // Walk-level semantics (terminate at END vs continue past it) live in
        // hii_sibt_blocks — judge ruling 2026-12-28 "a - terminate at end"
        // (spec §33.3.6.2 + in-image Insyde walk; see verify/scan-loop-skipwalk-evidence.md).
        return Ok((body, HiiSibtBlock { Type: block_type, Data: None }));
    }
    let (rest, ()) = match typ {
        0x10 => { let (i, _) = scsu_string(body)?; (i, ()) }
        0x11 => { let (i, _) = nom8::bytes::complete::take(1usize).parse(body)?; let (j, _) = scsu_string(i)?; (j, ()) }
        0x12 => { let (i, cnt) = nom8::number::complete::le_u16(body)?; let (j, _) = nom8::multi::count(scsu_string, cnt as usize).parse(i)?; (j, ()) }
        0x13 => { let (i, _) = nom8::bytes::complete::take(1usize).parse(body)?; let (j, cnt) = nom8::number::complete::le_u16(i)?; let (k, _) = nom8::multi::count(scsu_string, cnt as usize).parse(j)?; (k, ()) }
        0x14 => { let (i, _) = ucs2_string(body)?; (i, ()) }
        0x15 => { let (i, _) = nom8::bytes::complete::take(1usize).parse(body)?; let (j, _) = ucs2_string(i)?; (j, ()) }
        0x16 => { let (i, cnt) = nom8::number::complete::le_u16(body)?; let (j, _) = nom8::multi::count(ucs2_string, cnt as usize).parse(i)?; (j, ()) }
        0x17 => { let (i, _) = nom8::bytes::complete::take(1usize).parse(body)?; let (j, cnt) = nom8::number::complete::le_u16(i)?; let (k, _) = nom8::multi::count(ucs2_string, cnt as usize).parse(j)?; (k, ()) }
        0x20 => { let (i, _) = nom8::number::complete::le_u16(body)?; (i, ()) }
        0x21 => { let (i, _) = nom8::number::complete::le_u16(body)?; (i, ()) }
        0x22 => { let (i, _) = nom8::number::complete::le_u8(body)?; (i, ()) }
        0x30 => {
            // §33.3.6.2.3 + EDK2 FindStringBlock (judge ruling): Length is the WHOLE
            // block size, so payload = Length - 2 - w (w = Length-field width = 1).
            let (i, _) = nom8::number::complete::le_u8(body)?;
            let (j, l) = nom8::number::complete::le_u8(i)?;
            let n = match l.checked_sub(3) { Some(n) => n, None => return Err(verr(j)) };
            let (k, _) = nom8::bytes::complete::take(n as usize).parse(j)?;
            (k, ())
        }
        0x31 => {
            // §33.3.6.2.3: Length is the WHOLE block size; payload = Length - 4.
            let (i, _) = nom8::number::complete::le_u8(body)?;
            let (j, l) = nom8::number::complete::le_u16(i)?;
            let n = match l.checked_sub(4) { Some(n) => n, None => return Err(verr(j)) };
            let (k, _) = nom8::bytes::complete::take(n as usize).parse(j)?;
            (k, ())
        }
        0x32 => {
            // §33.3.6.2.3: Length is the WHOLE block size; payload = Length - 6.
            let (i, _) = nom8::number::complete::le_u8(body)?;
            let (j, l) = nom8::number::complete::le_u32(i)?;
            let n = match l.checked_sub(6) { Some(n) => n, None => return Err(verr(j)) };
            let (k, _) = nom8::bytes::complete::take(n as usize).parse(j)?;
            (k, ())
        }
        _ => return Err(verr(body)), // unknown block type: nom 4 switch! errored here too
    };
    let data = &body[..body.len() - rest.len()];
    Ok((rest, HiiSibtBlock { Type: block_type, Data: Some(data) }))
}

pub fn ucs2_string(input: &[u8]) -> nom8::IResult<&[u8], Vec<u16>> {
    let (input, (mut v, n)) = nom8::multi::many_till(
        nom8::number::complete::le_u16,
        nom8::combinator::verify(nom8::number::complete::le_u16, |n: &u16| *n == 0),
    ).parse(input)?;
    v.push(n);
    Ok((input, v))
}

pub fn scsu_string(input: &[u8]) -> nom8::IResult<&[u8], Vec<u8>> {
    let (input, (mut v, n)) = nom8::multi::many_till(
        nom8::number::complete::le_u8,
        nom8::combinator::verify(nom8::number::complete::le_u8, |n: &u8| *n == 0),
    ).parse(input)?;
    v.push(n);
    Ok((input, v))
}

pub fn sibt_string_scsu(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, s) = scsu_string(input)?;
    Ok((input, String::from_utf8_lossy(&s[..s.len() - 1]).to_string()))
}

pub fn sibt_string_scsu_font(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    sibt_string_scsu(input)
}

pub fn sibt_strings_scsu(input: &[u8]) -> nom8::IResult<&[u8], Vec<String>> {
    let (input, cnt) = nom8::number::complete::le_u16(input)?;
    nom8::multi::count(sibt_string_scsu, cnt as usize).parse(input)
}

pub fn sibt_strings_scsu_font(input: &[u8]) -> nom8::IResult<&[u8], Vec<String>> {
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    sibt_strings_scsu(input)
}

pub fn sibt_string_ucs2(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, s) = ucs2_string(input)?;
    Ok((input, String::from_utf16_lossy(&s[..s.len() - 1])))
}

pub fn sibt_string_ucs2_font(input: &[u8]) -> nom8::IResult<&[u8], String> {
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    sibt_string_ucs2(input)
}

pub fn sibt_strings_ucs2(input: &[u8]) -> nom8::IResult<&[u8], Vec<String>> {
    let (input, cnt) = nom8::number::complete::le_u16(input)?;
    nom8::multi::count(sibt_string_ucs2, cnt as usize).parse(input)
}

pub fn sibt_strings_ucs2_font(input: &[u8]) -> nom8::IResult<&[u8], Vec<String>> {
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    sibt_strings_ucs2(input)
}

// HII form package
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOperation<'a> {
    pub OpCode: IfrOpcode,
    pub Length: u8,
    pub ScopeStart: bool,
    pub Data: Option<&'a [u8]>,
    /// Judge ruling 2026-12-28 (C refined: "exact, covers everything"): the
    /// COMPLETE op byte slice exactly as parsed — opcode byte, raw length byte
    /// (including the scope bit), and payload — captured at parse time.
    pub Raw: &'a [u8],
}

pub fn ifr_operation(input: &[u8]) -> nom8::IResult<&[u8], IfrOperation<'_>> {
    let start = input;
    let (input, opcode) = nom8::number::complete::le_u8(input)?;
    let (input, len_raw) = nom8::number::complete::le_u8(input)?;
    let len = len_raw & 0x7F;
    if len < 2 {
        return Err(verr(input));
    }
    let (input, data) = if len > 2 {
        let (i, d) = nom8::bytes::complete::take((len - 2) as usize).parse(input)?;
        (i, Some(d))
    } else {
        (input, None)
    };
    Ok((input, IfrOperation {
        OpCode: IfrOpcode::from(opcode),
        Length: len,
        ScopeStart: (len_raw & 0x80) == 0x80,
        Data: data,
        Raw: &start[..start.len() - input.len()],
    }))
}

pub fn ifr_operations(input: &[u8]) -> nom8::IResult<&[u8], Vec<IfrOperation<'_>>> {
    nom8::multi::many1(nom8::combinator::complete(ifr_operation)).parse(input)
}

/// Task 3 ruling: `Data` stays `Option<&[u8]>`; zero-payload ops yield an empty slice through
/// this helper instead of panicking at `Data.unwrap()` call sites (finding 1, intended fix).
impl<'a> IfrOperation<'a> {
    pub fn data_or_empty(&self) -> &'a [u8] {
        self.Data.unwrap_or(&[])
    }
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrOpcode {
    Form,              // Form
    Subtitle,          // Subtible
    Text,              // Static text
    Image,             // Static image
    OneOf,             // One-of question
    CheckBox,          // Boolean question
    Numeric,           // Numeric question
    Password,          // Password string question
    OneOfOption,       // Option
    SuppressIf,        // Suppress-if conditional
    Locked,            // Marks statement as locked
    Action,            // Button question
    ResetButton,       // Reset button
    FormSet,           // Form set
    Ref,               // Cross-reference
    NoSubmitIf,        // Error checking conditional
    InconsistentIf,    // Error checking conditional
    EqIdVal,           // Return true if question value equals UINT16
    EqIdId,            // Return true if question value equals another question value
    EqIdValList,       // Return true if question value is found in list of UINT16s
    And,               // Push true if both sub-expression returns true
    Or,                // Push true if either sub-expressions returns true
    Not,               // Push false if sub-expression returns true, otherwise push true
    Rule,              // Create rule in current form
    GrayOutIf, // Nested statements, questions or options will not be selectable if expression returns true
    Date,      // Date
    Time,      // Time
    String,    // String
    Refresh,   // Interval for refreshing a question
    DisableIf, // Nested statements, questions or options will not be processed if expression returns true
    Animation, // Animation associated with question statement, form or form set
    ToLower,   // Convert a string on the expression stack to lower case
    ToUpper,   // Convert a string on the expression stack to upper case
    Map,       // Convert one value to another by selecting a match from a list
    OrderedList, // Ordered list
    VarStore,  // Define a buffer-style variable storage
    VarStoreNameValue, // Define a name/value style variable storage
    VarStoreEfi, // Define a UEFI variable style variable storage
    VarStoreDevice, // Specify the device path to use for variable storage
    Version, // Push the revision level of the UEFI Specification to which this Forms Processor is compliant
    End,     // Marks end of scope
    Match,   // Push TRUE if string matches a pattern
    Get,     // Return a stored value
    Set,     // Change a stored value
    Read,    // Provides a value for the current question or default
    Write,   // Change a value for the current question
    Equal,   // Push true if two expressions are equal
    NotEqual, // Push true if two expressions are not equal
    GreaterThan,
    GreaterEqual,
    LessThan,
    LessEqual,
    BitwiseAnd,
    BitwiseOr,
    BitwiseNot,
    ShiftLeft,
    ShiftRight,
    Add,
    Substract,
    Multiply,
    Divide,
    Modulo,
    RuleRef, // Evaluate a rule
    QuestionRef1,
    QuestionRef2,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    True,
    False,
    ToUint,
    ToString,
    ToBoolean,
    Mid,   // Extract portion of string or buffer
    Find,  // Find a string in a string
    Token, // Extract a delimited byte or character string from buffer or string
    StringRef1,
    StringRef2,
    Conditional, // Duplicate one of two expressions depending on result of the first expression
    QuestionRef3, // Push a question’s value from a different form
    Zero,
    One,
    Ones,         // Push a 0xFFFFFFFFFFFFFFFF
    Undefined,    // Push Undefined
    Length,       // Push length of buffer or string
    Dup,          // Duplicate top of expression stack
    This,         // Push the current question’s value
    Span,         // Return first matching/non-matching character in a string
    Value,        // Provide a value for a question
    Default,      // Provide a default value for a question
    DefaultStore, // Define a Default Type Declaration
    FormMap,      // Create a standards-map form
    Catenate,     // Push concatenated buffers or strings
    Guid,         // An extensible GUIDed op-code
    Security,     // Returns whether current user profile contains specified setup access privileges
    ModalTag,     // Specify current form is modal
    RefreshId,    // Establish an event group for refreshing a forms-based element
    WarningIf,    // Warning conditional
    Match2,       // Push TRUE if string matches a Regular Expression pattern
    Unknown(u8),
}

impl From<u8> for IfrOpcode {
    fn from(n: u8) -> IfrOpcode {
        match n {
            0x01 => IfrOpcode::Form,
            0x02 => IfrOpcode::Subtitle,
            0x03 => IfrOpcode::Text,
            0x04 => IfrOpcode::Image,
            0x05 => IfrOpcode::OneOf,
            0x06 => IfrOpcode::CheckBox,
            0x07 => IfrOpcode::Numeric,
            0x08 => IfrOpcode::Password,
            0x09 => IfrOpcode::OneOfOption,
            0x0A => IfrOpcode::SuppressIf,
            0x0B => IfrOpcode::Locked,
            0x0C => IfrOpcode::Action,
            0x0D => IfrOpcode::ResetButton,
            0x0E => IfrOpcode::FormSet,
            0x0F => IfrOpcode::Ref,
            0x10 => IfrOpcode::NoSubmitIf,
            0x11 => IfrOpcode::InconsistentIf,
            0x12 => IfrOpcode::EqIdVal,
            0x13 => IfrOpcode::EqIdId,
            0x14 => IfrOpcode::EqIdValList,
            0x15 => IfrOpcode::And,
            0x16 => IfrOpcode::Or,
            0x17 => IfrOpcode::Not,
            0x18 => IfrOpcode::Rule,
            0x19 => IfrOpcode::GrayOutIf,
            0x1A => IfrOpcode::Date,
            0x1B => IfrOpcode::Time,
            0x1C => IfrOpcode::String,
            0x1D => IfrOpcode::Refresh,
            0x1E => IfrOpcode::DisableIf,
            0x1F => IfrOpcode::Animation,
            0x20 => IfrOpcode::ToLower,
            0x21 => IfrOpcode::ToUpper,
            0x22 => IfrOpcode::Map,
            0x23 => IfrOpcode::OrderedList,
            0x24 => IfrOpcode::VarStore,
            0x25 => IfrOpcode::VarStoreNameValue,
            0x26 => IfrOpcode::VarStoreEfi,
            0x27 => IfrOpcode::VarStoreDevice,
            0x28 => IfrOpcode::Version,
            0x29 => IfrOpcode::End,
            0x2A => IfrOpcode::Match,
            0x2B => IfrOpcode::Get,
            0x2C => IfrOpcode::Set,
            0x2D => IfrOpcode::Read,
            0x2E => IfrOpcode::Write,
            0x2F => IfrOpcode::Equal,
            0x30 => IfrOpcode::NotEqual,
            0x31 => IfrOpcode::GreaterThan,
            0x32 => IfrOpcode::GreaterEqual,
            0x33 => IfrOpcode::LessThan,
            0x34 => IfrOpcode::LessEqual,
            0x35 => IfrOpcode::BitwiseAnd,
            0x36 => IfrOpcode::BitwiseOr,
            0x37 => IfrOpcode::BitwiseNot,
            0x38 => IfrOpcode::ShiftLeft,
            0x39 => IfrOpcode::ShiftRight,
            0x3A => IfrOpcode::Add,
            0x3B => IfrOpcode::Substract,
            0x3C => IfrOpcode::Multiply,
            0x3D => IfrOpcode::Divide,
            0x3E => IfrOpcode::Modulo,
            0x3F => IfrOpcode::RuleRef,
            0x40 => IfrOpcode::QuestionRef1,
            0x41 => IfrOpcode::QuestionRef2,
            0x42 => IfrOpcode::Uint8,
            0x43 => IfrOpcode::Uint16,
            0x44 => IfrOpcode::Uint32,
            0x45 => IfrOpcode::Uint64,
            0x46 => IfrOpcode::True,
            0x47 => IfrOpcode::False,
            0x48 => IfrOpcode::ToUint,
            0x49 => IfrOpcode::ToString,
            0x4A => IfrOpcode::ToBoolean,
            0x4B => IfrOpcode::Mid,
            0x4C => IfrOpcode::Find,
            0x4D => IfrOpcode::Token,
            0x4E => IfrOpcode::StringRef1,
            0x4F => IfrOpcode::StringRef2,
            0x50 => IfrOpcode::Conditional,
            0x51 => IfrOpcode::QuestionRef3,
            0x52 => IfrOpcode::Zero,
            0x53 => IfrOpcode::One,
            0x54 => IfrOpcode::Ones,
            0x55 => IfrOpcode::Undefined,
            0x56 => IfrOpcode::Length,
            0x57 => IfrOpcode::Dup,
            0x58 => IfrOpcode::This,
            0x59 => IfrOpcode::Span,
            0x5A => IfrOpcode::Value,
            0x5B => IfrOpcode::Default,
            0x5C => IfrOpcode::DefaultStore,
            0x5D => IfrOpcode::FormMap,
            0x5E => IfrOpcode::Catenate,
            0x5F => IfrOpcode::Guid,
            0x60 => IfrOpcode::Security,
            0x61 => IfrOpcode::ModalTag,
            0x62 => IfrOpcode::RefreshId,
            0x63 => IfrOpcode::WarningIf,
            0x64 => IfrOpcode::Match2,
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
            IfrOpcode::Image => 0x04,
            IfrOpcode::OneOf => 0x05,
            IfrOpcode::CheckBox => 0x06,
            IfrOpcode::Numeric => 0x07,
            IfrOpcode::Password => 0x08,
            IfrOpcode::OneOfOption => 0x09,
            IfrOpcode::SuppressIf => 0x0A,
            IfrOpcode::Locked => 0x0B,
            IfrOpcode::Action => 0x0C,
            IfrOpcode::ResetButton => 0x0D,
            IfrOpcode::FormSet => 0x0E,
            IfrOpcode::Ref => 0x0F,
            IfrOpcode::NoSubmitIf => 0x10,
            IfrOpcode::InconsistentIf => 0x11,
            IfrOpcode::EqIdVal => 0x12,
            IfrOpcode::EqIdId => 0x13,
            IfrOpcode::EqIdValList => 0x14,
            IfrOpcode::And => 0x15,
            IfrOpcode::Or => 0x16,
            IfrOpcode::Not => 0x17,
            IfrOpcode::Rule => 0x18,
            IfrOpcode::GrayOutIf => 0x19,
            IfrOpcode::Date => 0x1A,
            IfrOpcode::Time => 0x1B,
            IfrOpcode::String => 0x1C,
            IfrOpcode::Refresh => 0x1D,
            IfrOpcode::DisableIf => 0x1E,
            IfrOpcode::Animation => 0x1F,
            IfrOpcode::ToLower => 0x20,
            IfrOpcode::ToUpper => 0x21,
            IfrOpcode::Map => 0x22,
            IfrOpcode::OrderedList => 0x23,
            IfrOpcode::VarStore => 0x24,
            IfrOpcode::VarStoreNameValue => 0x25,
            IfrOpcode::VarStoreEfi => 0x26,
            IfrOpcode::VarStoreDevice => 0x27,
            IfrOpcode::Version => 0x28,
            IfrOpcode::End => 0x29,
            IfrOpcode::Match => 0x2A,
            IfrOpcode::Get => 0x2B,
            IfrOpcode::Set => 0x2C,
            IfrOpcode::Read => 0x2D,
            IfrOpcode::Write => 0x2E,
            IfrOpcode::Equal => 0x2F,
            IfrOpcode::NotEqual => 0x30,
            IfrOpcode::GreaterThan => 0x31,
            IfrOpcode::GreaterEqual => 0x32,
            IfrOpcode::LessThan => 0x33,
            IfrOpcode::LessEqual => 0x34,
            IfrOpcode::BitwiseAnd => 0x35,
            IfrOpcode::BitwiseOr => 0x36,
            IfrOpcode::BitwiseNot => 0x37,
            IfrOpcode::ShiftLeft => 0x38,
            IfrOpcode::ShiftRight => 0x39,
            IfrOpcode::Add => 0x3A,
            IfrOpcode::Substract => 0x3B,
            IfrOpcode::Multiply => 0x3C,
            IfrOpcode::Divide => 0x3D,
            IfrOpcode::Modulo => 0x3E,
            IfrOpcode::RuleRef => 0x3F,
            IfrOpcode::QuestionRef1 => 0x40,
            IfrOpcode::QuestionRef2 => 0x41,
            IfrOpcode::Uint8 => 0x42,
            IfrOpcode::Uint16 => 0x43,
            IfrOpcode::Uint32 => 0x44,
            IfrOpcode::Uint64 => 0x45,
            IfrOpcode::True => 0x46,
            IfrOpcode::False => 0x47,
            IfrOpcode::ToUint => 0x48,
            IfrOpcode::ToString => 0x49,
            IfrOpcode::ToBoolean => 0x4A,
            IfrOpcode::Mid => 0x4B,
            IfrOpcode::Find => 0x4C,
            IfrOpcode::Token => 0x4D,
            IfrOpcode::StringRef1 => 0x4E,
            IfrOpcode::StringRef2 => 0x4F,
            IfrOpcode::Conditional => 0x50,
            IfrOpcode::QuestionRef3 => 0x51,
            IfrOpcode::Zero => 0x52,
            IfrOpcode::One => 0x53,
            IfrOpcode::Ones => 0x54,
            IfrOpcode::Undefined => 0x55,
            IfrOpcode::Length => 0x56,
            IfrOpcode::Dup => 0x57,
            IfrOpcode::This => 0x58,
            IfrOpcode::Span => 0x59,
            IfrOpcode::Value => 0x5A,
            IfrOpcode::Default => 0x5B,
            IfrOpcode::DefaultStore => 0x5C,
            IfrOpcode::FormMap => 0x5D,
            IfrOpcode::Catenate => 0x5E,
            IfrOpcode::Guid => 0x5F,
            IfrOpcode::Security => 0x60,
            IfrOpcode::ModalTag => 0x61,
            IfrOpcode::RefreshId => 0x62,
            IfrOpcode::WarningIf => 0x63,
            IfrOpcode::Match2 => 0x64,
            IfrOpcode::Unknown(m) => m,
        }
    }
}

impl fmt::Display for IfrOperation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let opcode: u8 = self.OpCode.into();
        let raw_len = 
        if self.ScopeStart {
            self.Length | 0x80
        } else {
            self.Length
        }; 

        write!(
            f,
            "{{ {opcode:02X} {raw_len:02X}",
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
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub Flags: u8,
}

pub fn ifr_subtitle(input: &[u8]) -> nom8::IResult<&[u8], IfrSubtitle> {
    let (input, p) = nom8::number::complete::le_u16(input)?;
    let (input, h) = nom8::number::complete::le_u16(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrSubtitle {
        PromptStringId: p,
        HelpStringId: h,
        Flags: f,
    }))
}

//
//0x03 => IfrOpcode::Text
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrText {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub TextId: u16,
}

pub fn ifr_text(input: &[u8]) -> nom8::IResult<&[u8], IfrText> {
    let (input, p) = nom8::number::complete::le_u16(input)?;
    let (input, h) = nom8::number::complete::le_u16(input)?;
    let (input, t) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrText {
        PromptStringId: p,
        HelpStringId: h,
        TextId: t,
    }))
}

//
//0x04 => IfrOpcode::Image
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrImage {
    pub ImageId: u16,
}

pub fn ifr_image(input: &[u8]) -> nom8::IResult<&[u8], IfrImage> {
    let (input, iid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrImage { ImageId: iid }))
}

//
//0x05 => IfrOpcode::OneOf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOneOf {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub Flags: u8,
    pub MinMaxStepData8: [Option<u8>; 3],
    pub MinMaxStepData16: [Option<u16>; 3],
    pub MinMaxStepData32: [Option<u32>; 3],
    pub MinMaxStepData64: [Option<u64>; 3],
}

pub fn ifr_one_of(input: &[u8]) -> nom8::IResult<&[u8], IfrOneOf> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, mms8_0) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms8_1) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms8_2) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms16_0) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms16_1) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms16_2) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms32_0) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms32_1) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms32_2) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms64_0) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    let (input, mms64_1) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    let (input, mms64_2) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    Ok((input, IfrOneOf {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        Flags: f,
        MinMaxStepData8: [mms8_0, mms8_1, mms8_2],
        MinMaxStepData16: [mms16_0, mms16_1, mms16_2],
        MinMaxStepData32: [mms32_0, mms32_1, mms32_2],
        MinMaxStepData64: [mms64_0, mms64_1, mms64_2],
    }))
}

//
//0x06 => IfrOpcode::CheckBox
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrCheckBox {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub Flags: u8,
}

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrCheckBoxDefaultFlags {
    Default = 0x01,
    MfgDefault = 0x02,
}

pub fn ifr_check_box(input: &[u8]) -> nom8::IResult<&[u8], IfrCheckBox> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrCheckBox {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        Flags: f,
    }))
}

//
//0x07 => IfrOpcode::Numeric
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrNumeric {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub Flags: u8,
    pub MinMaxStepData8: [Option<u8>; 3],
    pub MinMaxStepData16: [Option<u16>; 3],
    pub MinMaxStepData32: [Option<u32>; 3],
    pub MinMaxStepData64: [Option<u64>; 3],
}

pub fn ifr_numeric(input: &[u8]) -> nom8::IResult<&[u8], IfrNumeric> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    let (input, mms8_0) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms8_1) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms8_2) = nom8::combinator::cond(f & 0x03 == 0, nom8::number::complete::le_u8).parse(input)?;
    let (input, mms16_0) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms16_1) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms16_2) = nom8::combinator::cond(f & 0x03 == 1, nom8::number::complete::le_u16).parse(input)?;
    let (input, mms32_0) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms32_1) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms32_2) = nom8::combinator::cond(f & 0x03 == 2, nom8::number::complete::le_u32).parse(input)?;
    let (input, mms64_0) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    let (input, mms64_1) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    let (input, mms64_2) = nom8::combinator::cond(f & 0x03 == 3, nom8::number::complete::le_u64).parse(input)?;
    Ok((input, IfrNumeric {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        Flags: f,
        MinMaxStepData8: [mms8_0, mms8_1, mms8_2],
        MinMaxStepData16: [mms16_0, mms16_1, mms16_2],
        MinMaxStepData32: [mms32_0, mms32_1, mms32_2],
        MinMaxStepData64: [mms64_0, mms64_1, mms64_2],
    }))
}

//
//0x08 => IfrOpcode::Password
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrPassword {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub MinSize: u16,
    pub MaxSize: u16,
}

pub fn ifr_password(input: &[u8]) -> nom8::IResult<&[u8], IfrPassword> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, ms) = nom8::number::complete::le_u16(input)?;
    let (input, xs) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrPassword {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        MinSize: ms,
        MaxSize: xs,
    }))
}

//
//0x09 => IfrOpcode::OneOfOption
//
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrOneOfOptionDefaultFlags {
    Default = 0x10,
    MfgDefault = 0x20,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct HiiTime {
    pub Hour: u8,
    pub Minute: u8,
    pub Second: u8,
}

pub fn hii_time(input: &[u8]) -> nom8::IResult<&[u8], HiiTime> {
    let (input, h) = nom8::number::complete::le_u8(input)?;
    let (input, m) = nom8::number::complete::le_u8(input)?;
    let (input, s) = nom8::number::complete::le_u8(input)?;
    Ok((input, HiiTime {
        Hour: h,
        Minute: m,
        Second: s,
    }))
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct HiiDate {
    pub Year: u16,
    pub Month: u8,
    pub Day: u8,
}

pub fn hii_date(input: &[u8]) -> nom8::IResult<&[u8], HiiDate> {
    let (input, y) = nom8::number::complete::le_u16(input)?;
    let (input, m) = nom8::number::complete::le_u8(input)?;
    let (input, d) = nom8::number::complete::le_u8(input)?;
    Ok((input, HiiDate {
        Year: y,
        Month: m,
        Day: d,
    }))
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct HiiRef {
    pub QuestionId: Option<u16>,
    pub FormId: Option<u16>,
    pub FormSetGuid: Option<Guid>,
    pub DevicePathStringId: Option<u16>,
}

pub fn hii_ref(input: &[u8]) -> nom8::IResult<&[u8], HiiRef> {
    // peek!(rest) bound once at entry; all cond thresholds use that snapshot.
    let remaining = input.len();
    // OFF-BY-TWO FIX: DevicePathStringId threshold 24 -> 22. The optional span
    // is QuestionId(2) + FormId(2) + FormSetGuid(16) + DevicePathStringId(2)
    // = 22 bytes (UEFI 2.11 section 33.3.8.3.59); 24 dropped the field on
    // 22-23 byte spans.
    let (input, qid) = nom8::combinator::cond(remaining >= 2, nom8::number::complete::le_u16).parse(input)?;
    let (input, fid) = nom8::combinator::cond(remaining >= 4, nom8::number::complete::le_u16).parse(input)?;
    let (input, fsg) = nom8::combinator::cond(remaining >= 20, guid).parse(input)?;
    let (input, dpid) = nom8::combinator::cond(remaining >= 22, nom8::number::complete::le_u16).parse(input)?;
    Ok((input, HiiRef {
        QuestionId: qid,
        FormId: fid,
        FormSetGuid: fsg,
        DevicePathStringId: dpid,
    }))
}

#[derive(Debug, Eq, PartialEq, Clone)]
pub enum IfrTypeValue {
    NumSize8(u8),
    NumSize16(u16),
    NumSize32(u32),
    NumSize64(u64),
    Boolean(bool),
    Time(HiiTime),
    Date(HiiDate),
    String(u16),
    Other,
    Undefined,
    Action(u16),
    Buffer(Vec<u8>),
    Ref(HiiRef),
    Unknown(u8),
}

impl fmt::Display for IfrTypeValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            IfrTypeValue::NumSize8(x) => write!(f, "{x}"),
            IfrTypeValue::NumSize16(x) => write!(f, "{x}"),
            IfrTypeValue::NumSize32(x) => write!(f, "{x}"),
            IfrTypeValue::NumSize64(x) => write!(f, "{x}"),
            IfrTypeValue::Boolean(x) => write!(f, "{x}"),
            IfrTypeValue::Time(x) => write!(f, "{:02}:{:02}:{:02}", x.Hour, x.Minute, x.Second),
            IfrTypeValue::Date(x) => write!(f, "{:04}-{:02}-{:02}", x.Year, x.Month, x.Day),
            IfrTypeValue::String(x) => write!(f, "StringId: 0x{x:X}"),
            IfrTypeValue::Other => write!(f, "Other"),
            IfrTypeValue::Undefined => write!(f, "Undefined"),
            IfrTypeValue::Action(x) => write!(f, "Action: 0x{x:X}"),
            IfrTypeValue::Buffer(ref x) => write!(f, "Buffer: {x:?}"),
            IfrTypeValue::Ref(x) => {
                write!(f, "Ref").unwrap();
                if let Some(y) = x.QuestionId {
                    write!(f, " QuestionId: 0x{y:X}").unwrap();
                }
                if let Some(y) = x.FormId {
                    write!(f, " FormId: 0x{y:X}").unwrap();
                }
                if let Some(y) = x.FormSetGuid {
                    write!(f, " FormSetGuid: {y}").unwrap();
                }
                if let Some(y) = x.DevicePathStringId {
                    write!(f, " DevicePathId: {y}").unwrap();
                }
                write!(f, "")
            }
            IfrTypeValue::Unknown(x) => write!(f, "Unknown: {x:?}"),
        }
    }
}

fn ifr_type_value(input: &[u8]) -> nom8::IResult<&[u8], IfrTypeValue> {
    // nom 4 switch!(le_u8, ...) -> le_u8 + Rust match (same mapping as SIBT).
    let (input, tag) = nom8::number::complete::le_u8(input)?;
    let (input, val) = match tag {
        0x00 => {
            let (i, v) = nom8::number::complete::le_u8(input)?;
            (i, IfrTypeValue::NumSize8(v))
        }
        0x01 => {
            let (i, v) = nom8::number::complete::le_u16(input)?;
            (i, IfrTypeValue::NumSize16(v))
        }
        0x02 => {
            let (i, v) = nom8::number::complete::le_u32(input)?;
            (i, IfrTypeValue::NumSize32(v))
        }
        0x03 => {
            let (i, v) = nom8::number::complete::le_u64(input)?;
            (i, IfrTypeValue::NumSize64(v))
        }
        0x04 => {
            let (i, v) = nom8::number::complete::le_u8(input)?;
            (i, IfrTypeValue::Boolean(v != 0))
        }
        0x05 => {
            let (i, v) = hii_time(input)?;
            (i, IfrTypeValue::Time(v))
        }
        0x06 => {
            let (i, v) = hii_date(input)?;
            (i, IfrTypeValue::Date(v))
        }
        0x07 => {
            let (i, v) = nom8::number::complete::le_u16(input)?;
            (i, IfrTypeValue::String(v))
        }
        0x08 => (input, IfrTypeValue::Other),
        0x09 => (input, IfrTypeValue::Undefined),
        0x0A => {
            let (i, v) = nom8::number::complete::le_u16(input)?;
            (i, IfrTypeValue::Action(v))
        }
        0x0B => {
            // rest: Buffer takes everything remaining.
            let b = input;
            (&b[b.len()..], IfrTypeValue::Buffer(b.to_vec()))
        }
        0x0C => {
            let (i, v) = hii_ref(input)?;
            (i, IfrTypeValue::Ref(v))
        }
        x => (input, IfrTypeValue::Unknown(x)),
    };
    // nom 4 ended with `>> rest`: consume and discard everything remaining.
    Ok((&input[input.len()..], val))
}

#[derive(Debug, PartialEq, Eq)]
pub struct IfrOneOfOption {
    pub OptionStringId: u16,
    pub Flags: u8,
    pub Value: IfrTypeValue,
}

pub fn ifr_one_of_option(input: &[u8]) -> nom8::IResult<&[u8], IfrOneOfOption> {
    let (input, osid) = nom8::number::complete::le_u16(input)?;
    let (input, flgs) = nom8::number::complete::le_u8(input)?;
    let (input, val) = ifr_type_value(input)?;
    Ok((input, IfrOneOfOption {
        OptionStringId: osid,
        Flags: flgs,
        Value: val,
    }))
}

//0x0A => IfrOpcode::SuppressIf
//0x0B => IfrOpcode::Locked

//
//0x0C => IfrOpcode::Action
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrAction {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub ConfigStringId: Option<u16>,
}

pub fn ifr_action(input: &[u8]) -> nom8::IResult<&[u8], IfrAction> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    // peek!(rest) bound once at this point; cond_with_error!(r.len() >= 2, le_u16) -> cond(...)
    let remaining = input.len();
    let (input, csid) = nom8::combinator::cond(remaining >= 2, nom8::number::complete::le_u16).parse(input)?;
    Ok((input, IfrAction {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        ConfigStringId: csid,
    }))
}

//
//0x0D => IfrOpcode::ResetButton
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrResetButton {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub DefaultId: u16,
}

pub fn ifr_reset_button(input: &[u8]) -> nom8::IResult<&[u8], IfrResetButton> {
    let (input, p) = nom8::number::complete::le_u16(input)?;
    let (input, h) = nom8::number::complete::le_u16(input)?;
    let (input, d) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrResetButton {
        PromptStringId: p,
        HelpStringId: h,
        DefaultId: d,
    }))
}

//
//0x0E => IfrOpcode::FormSet
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrFormSet {
    pub Guid: Guid,
    pub TitleStringId: u16,
    pub HelpStringId: u16,
    pub Flags: Option<u8>,
    pub ClassGuids: Option<Vec<Guid>>,
}

// Making Flags optional here is required because of some files found in the wild
pub fn ifr_form_set(input: &[u8]) -> nom8::IResult<&[u8], IfrFormSet> {
    let (input, mg) = guid(input)?;
    let (input, tsid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    // peek!(rest) bound once here; all three conditions use that snapshot.
    let remaining = input.len();
    let (input, flags) = nom8::combinator::cond(remaining > 0, nom8::number::complete::le_u8).parse(input)?;
    // value!(flags.unwrap() & 0x03) consumes no input; flags is Some whenever
    // remaining > 0, so the unwrap cannot panic here (same as nom 4).
    let guids_count = if remaining > 0 { Some(flags.unwrap() & 0x03) } else { None };
    let (input, guids) = if remaining > 0 {
        let (i, v) = nom8::multi::count(guid, guids_count.unwrap() as usize).parse(input)?;
        (i, Some(v))
    } else {
        (input, None)
    };
    Ok((input, IfrFormSet {
        Guid: mg,
        TitleStringId: tsid,
        HelpStringId: hsid,
        Flags: flags,
        ClassGuids: guids,
    }))
}

//
//0x0F => IfrOpcode::Ref
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRef {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub FormId: Option<u16>,
    pub RefQuestionId: Option<u16>,
    pub FormSetGuid: Option<Guid>,
    pub DevicePathId: Option<u16>,
}

pub fn ifr_ref(input: &[u8]) -> nom8::IResult<&[u8], IfrRef> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    // peek!(rest) bound once here; cond thresholds use that snapshot.
    let remaining = input.len();
    // OFF-BY-TWO FIX: DevicePathId threshold 24 -> 22. Optional span =
    // FormId(2) + RefQuestionId(2) + FormSetGuid(16) + DevicePathId(2)
    // = 22 bytes (UEFI 2.11 section 33.3.8.3.59).
    let (input, fid) = nom8::combinator::cond(remaining >= 2, nom8::number::complete::le_u16).parse(input)?;
    let (input, rqid) = nom8::combinator::cond(remaining >= 4, nom8::number::complete::le_u16).parse(input)?;
    let (input, fsg) = nom8::combinator::cond(remaining >= 20, guid).parse(input)?;
    let (input, dpid) = nom8::combinator::cond(remaining >= 22, nom8::number::complete::le_u16).parse(input)?;
    Ok((input, IfrRef {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        FormId: fid,
        RefQuestionId: rqid,
        FormSetGuid: fsg,
        DevicePathId: dpid,
    }))
}

//0x10 => IfrOpcode::NoSubmitIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrNoSumbitIf {
    pub ErrorStringId: u16,
}

pub fn ifr_no_submit_if(input: &[u8]) -> nom8::IResult<&[u8], IfrNoSumbitIf> {
    let (input, esid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrNoSumbitIf {
        ErrorStringId: esid,
    }))
}

//
//0x11 => IfrOpcode::InconsistentIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrInconsistentIf {
    pub ErrorStringId: u16,
}

pub fn ifr_inconsistent_if(input: &[u8]) -> nom8::IResult<&[u8], IfrInconsistentIf> {
    let (input, esid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrInconsistentIf {
        ErrorStringId: esid,
    }))
}

//
//0x12 => IfrOpcode::EqIdVal
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdVal {
    pub QuestionId: u16,
    pub Value: u16,
}

pub fn ifr_eq_id_val(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdVal> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, val) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrEqIdVal {
        QuestionId: qid,
        Value: val,
    }))
}

//
//0x13 => IfrOpcode::EqIdId
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdId {
    pub QuestionId: u16,
    pub OtherQuestionId: u16,
}

pub fn ifr_eq_id_id(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdId> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, oid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrEqIdId {
        QuestionId: qid,
        OtherQuestionId: oid,
    }))
}

//
//0x14 => IfrOpcode::EqIdValList
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrEqIdValList {
    pub QuestionId: u16,
    pub Values: Vec<u16>,
}

pub fn ifr_eq_id_val_list(input: &[u8]) -> nom8::IResult<&[u8], IfrEqIdValList> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, len) = nom8::number::complete::le_u16(input)?;
    let (input, val) = nom8::multi::count(nom8::number::complete::le_u16, len as usize).parse(input)?;
    Ok((input, IfrEqIdValList {
        QuestionId: qid,
        Values: val,
    }))
}

//0x15 => IfrOpcode::And
//0x16 => IfrOpcode::Or
//0x17 => IfrOpcode::Not

//
//0x18 => IfrOpcode::Rule
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRule {
    pub RuleId: u8,
}

pub fn ifr_rule(input: &[u8]) -> nom8::IResult<&[u8], IfrRule> {
    let (input, rid) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrRule {
        RuleId: rid,
    }))
}

//0x19 => IfrOpcode::GrayOutIf

//
//0x1A => IfrOpcode::Date
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrDate {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub Flags: u8,
}

pub fn ifr_date(input: &[u8]) -> nom8::IResult<&[u8], IfrDate> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrDate {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        Flags: f,
    }))
}

//
//0x1B => IfrOpcode::Time
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrTime {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub Flags: u8,
}

pub fn ifr_time(input: &[u8]) -> nom8::IResult<&[u8], IfrTime> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrTime {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        Flags: f,
    }))
}

//
//0x1C => IfrOpcode::String
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrString {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub MinSize: u8,
    pub MaxSize: u8,
    pub Flags: u8,
}

pub fn ifr_string(input: &[u8]) -> nom8::IResult<&[u8], IfrString> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, ms) = nom8::number::complete::le_u8(input)?;
    let (input, xs) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrString {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        MinSize: ms,
        MaxSize: xs,
        Flags: f,
    }))
}

//
//0x1D => IfrOpcode::Refresh
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRefresh {
    pub RefreshInterval: u8,
}

pub fn ifr_refresh(input: &[u8]) -> nom8::IResult<&[u8], IfrRefresh> {
    let (input, ri) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrRefresh {
        RefreshInterval: ri,
    }))
}

//0x1E => IfrOpcode::DisableIf

//
//0x1F => IfrOpcode::Animation
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrAnimation {
    pub AnimationId: u16,
}

pub fn ifr_animation(input: &[u8]) -> nom8::IResult<&[u8], IfrAnimation> {
    let (input, aid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrAnimation {
        AnimationId: aid,
    }))
}

//0x20 => IfrOpcode::ToLower
//0x21 => IfrOpcode::ToUpper
//0x22 => IfrOpcode::Map

//
//0x23 => IfrOpcode::OrderedList
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrOrderedList {
    pub PromptStringId: u16,
    pub HelpStringId: u16,
    pub QuestionId: u16,
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub QuestionFlags: u8,
    pub MaxContainers: u8,
    pub Flags: u8,
}

pub fn ifr_ordered_list(input: &[u8]) -> nom8::IResult<&[u8], IfrOrderedList> {
    let (input, psid) = nom8::number::complete::le_u16(input)?;
    let (input, hsid) = nom8::number::complete::le_u16(input)?;
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, qf) = nom8::number::complete::le_u8(input)?;
    let (input, mc) = nom8::number::complete::le_u8(input)?;
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrOrderedList {
        PromptStringId: psid,
        HelpStringId: hsid,
        QuestionId: qid,
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        QuestionFlags: qf,
        MaxContainers: mc,
        Flags: f,
    }))
}

//
//0x24 => IfrOpcode::VarStore
//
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
    // take_until_and_consume!("\x00"): bytes before the NUL, and the NUL itself
    // is consumed too.
    let (input, name) = nom8::bytes::complete::take_until(&b"\x00"[..]).parse(input)?;
    let (input, _) = nom8::bytes::complete::take(1usize).parse(input)?;
    Ok((input, IfrVarStore {
        Guid: g,
        VarStoreId: vsid,
        Size: size,
        Name: String::from_utf8_lossy(name).to_string(),
    }))
}

//
//0x25 => IfrOpcode::VarStoreNameValue
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStoreNameValue {
    pub VarStoreId: u16,
    pub Guid: Guid,
}

pub fn ifr_var_store_name_value(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStoreNameValue> {
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, g) = guid(input)?;
    Ok((input, IfrVarStoreNameValue {
        VarStoreId: vsid,
        Guid: g,
    }))
}

//
//0x26 => IfrOpcode::VarStoreEfi
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStoreEfi {
    pub VarStoreId: u16,
    pub Guid: Guid,
    pub Attributes: u32,
    pub Size: Option<u16>,
    pub Name: Option<String>,
}

pub fn ifr_var_store_efi(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStoreEfi> {
    // peek!(rest) bound once at entry; cond thresholds use that snapshot.
    let remaining = input.len();
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, g) = guid(input)?;
    let (input, atr) = nom8::number::complete::le_u32(input)?;
    let (input, size) = nom8::combinator::cond(remaining >= 24, nom8::number::complete::le_u16).parse(input)?;
    // cond_with_error!(remaining >= 26, take_until_and_consume!("\x00"))
    let (input, name) = if remaining >= 26 {
        let (i, n) = nom8::bytes::complete::take_until(&b"\x00"[..]).parse(input)?;
        let (i, _) = nom8::bytes::complete::take(1usize).parse(i)?;
        (i, Some(n))
    } else {
        (input, None)
    };
    Ok((input, IfrVarStoreEfi {
        VarStoreId: vsid,
        Guid: g,
        Attributes: atr,
        Size: size,
        Name: name.map(|n| String::from_utf8_lossy(n).to_string())
    }))
}

//
//0x27 => IfrOpcode::VarStoreDevice
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrVarStoreDevice {
    pub DevicePathStringId: u16,
}

pub fn ifr_var_store_device(input: &[u8]) -> nom8::IResult<&[u8], IfrVarStoreDevice> {
    let (input, dp) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrVarStoreDevice {
        DevicePathStringId: dp,
    }))
}

//0x28 => IfrOpcode::Version
//0x29 => IfrOpcode::End
//0x2A => IfrOpcode::Match

//
//0x2B => IfrOpcode::Get
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrGet {
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub VarStoreType: u8,
}

pub fn ifr_get(input: &[u8]) -> nom8::IResult<&[u8], IfrGet> {
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, vst) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrGet {
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        VarStoreType: vst,
    }))
}

//
//0x2C => IfrOpcode::Set
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSet {
    pub VarStoreId: u16,
    pub VarStoreInfo: u16,
    pub VarStoreType: u8,
}

pub fn ifr_set(input: &[u8]) -> nom8::IResult<&[u8], IfrSet> {
    let (input, vsid) = nom8::number::complete::le_u16(input)?;
    let (input, vsin) = nom8::number::complete::le_u16(input)?;
    let (input, vst) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrSet {
        VarStoreId: vsid,
        VarStoreInfo: vsin,
        VarStoreType: vst,
    }))
}

//
//0x3F => IfrOpcode::RuleRef
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRuleRef {
    pub RuleId: u8,
}

pub fn ifr_rule_ref(input: &[u8]) -> nom8::IResult<&[u8], IfrRuleRef> {
    let (input, rid) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrRuleRef {
        RuleId: rid,
    }))
}

//
//0x40 => IfrOpcode::QuestionRef1
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrQuestionRef1 {
    pub QuestionId: u16,
}

pub fn ifr_question_ref_1(input: &[u8]) -> nom8::IResult<&[u8], IfrQuestionRef1> {
    let (input, qid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrQuestionRef1 {
        QuestionId: qid,
    }))
}

//0x41 => IfrOpcode::QuestionRef2

//
//0x42 => IfrOpcode::Uint8
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrUint8 {
    pub Value: u8,
}

pub fn ifr_uint8(input: &[u8]) -> nom8::IResult<&[u8], IfrUint8> {
    let (input, u) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrUint8 {
        Value: u,
    }))
}

//
//0x43 => IfrOpcode::Uint16
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrUint16 {
    pub Value: u16,
}

pub fn ifr_uint16(input: &[u8]) -> nom8::IResult<&[u8], IfrUint16> {
    let (input, u) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrUint16 {
        Value: u,
    }))
}

//
//0x44 => IfrOpcode::Uint32
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrUint32 {
    pub Value: u32,
}

pub fn ifr_uint32(input: &[u8]) -> nom8::IResult<&[u8], IfrUint32> {
    let (input, u) = nom8::number::complete::le_u32(input)?;
    Ok((input, IfrUint32 {
        Value: u,
    }))
}

//
//0x45 => IfrOpcode::Uint64
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrUint64 {
    pub Value: u64,
}

pub fn ifr_uint64(input: &[u8]) -> nom8::IResult<&[u8], IfrUint64> {
    let (input, u) = nom8::number::complete::le_u64(input)?;
    Ok((input, IfrUint64 {
        Value: u,
    }))
}

//0x46 => IfrOpcode::True
//0x47 => IfrOpcode::False
//0x48 => IfrOpcode::ToUint

//
//0x49 => IfrOpcode::ToString
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrToString {
    pub Format: u8,
}

pub fn ifr_to_string(input: &[u8]) -> nom8::IResult<&[u8], IfrToString> {
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrToString {
        Format: f,
    }))
}

//0x4A => IfrOpcode::ToBoolean
//0x4B => IfrOpcode::Mid

//
//0x4C => IfrOpcode::Find
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrFind {
    pub Format: u8,
}

pub fn ifr_find(input: &[u8]) -> nom8::IResult<&[u8], IfrFind> {
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrFind {
        Format: f,
    }))
}

//0x4D => IfrOpcode::Token

//
//0x4E => IfrOpcode::StringRef1
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrStringRef1 {
    pub StringId: u16,
}

pub fn ifr_string_ref_1(input: &[u8]) -> nom8::IResult<&[u8], IfrStringRef1> {
    let (input, sid) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrStringRef1 {
        StringId: sid,
    }))
}

//0x4F => IfrOpcode::StringRef2
//0x50 => IfrOpcode::Conditional

//
//0x51 => IfrOpcode::QuestionRef3
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrQuestionRef3 {
    pub DevicePathId: Option<u16>,
    pub QuestionGuid: Option<Guid>,
}

pub fn ifr_question_ref_3(input: &[u8]) -> nom8::IResult<&[u8], IfrQuestionRef3> {
    // peek!(rest) bound once at entry; thresholds already cumulative/correct.
    let remaining = input.len();
    let (input, dpid) = nom8::combinator::cond(remaining >= 2, nom8::number::complete::le_u16).parse(input)?;
    let (input, qg) = nom8::combinator::cond(remaining >= 2 + 16, guid).parse(input)?;
    Ok((input, IfrQuestionRef3 {
        DevicePathId: dpid,
        QuestionGuid: qg,
    }))
}

//0x52 => IfrOpcode::Zero
//0x53 => IfrOpcode::One
//0x54 => IfrOpcode::Ones
//0x55 => IfrOpcode::Undefined
//0x56 => IfrOpcode::Length
//0x57 => IfrOpcode::Dup
//0x58 => IfrOpcode::This

//
//0x59 => IfrOpcode::Span
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSpan {
    pub Flags: u8,
}

pub fn ifr_span(input: &[u8]) -> nom8::IResult<&[u8], IfrSpan> {
    let (input, f) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrSpan {
        Flags: f,
    }))
}

//0x5A => IfrOpcode::Value

//
//0x5B => IfrOpcode::Default
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrDefault {
    pub DefaultId: u16,
    pub Value: IfrTypeValue,
}

pub fn ifr_default(input: &[u8]) -> nom8::IResult<&[u8], IfrDefault> {
    let (input, did) = nom8::number::complete::le_u16(input)?;
    let (input, val) = ifr_type_value(input)?;
    Ok((input, IfrDefault {
        DefaultId: did,
        Value: val
    }))
}

//
//0x5C => IfrOpcode::DefaultStore
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrDefaultStore {
    pub NameStringId: u16,
    pub DefaultId: u16,
}

pub fn ifr_default_store(input: &[u8]) -> nom8::IResult<&[u8], IfrDefaultStore> {
    let (input, nsid) = nom8::number::complete::le_u16(input)?;
    let (input, did) = nom8::number::complete::le_u16(input)?;
    Ok((input, IfrDefaultStore {
        NameStringId: nsid,
        DefaultId: did,
    }))
}

//
//0x5D => IfrOpcode::FormMap
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrFormMapMethod {
    pub MethodTitleId: u16,
    pub MethodIdentifier: Guid,
}

pub fn ifr_form_map_method(input: &[u8]) -> nom8::IResult<&[u8], IfrFormMapMethod> {
    let (input, mtl) = nom8::number::complete::le_u16(input)?;
    let (input, mid) = guid(input)?;
    Ok((input, IfrFormMapMethod {
        MethodTitleId: mtl,
        MethodIdentifier: mid,
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub struct IfrFormMap {
    pub FormId: u16,
    pub Methods: Vec<IfrFormMapMethod>,
}

pub fn ifr_form_map(input: &[u8]) -> nom8::IResult<&[u8], IfrFormMap> {
    let (input, fid) = nom8::number::complete::le_u16(input)?;
    // many1!(complete!(p)): keep parsing until the first failure; at least one.
    let (input, mv) = nom8::multi::many1(nom8::combinator::complete(ifr_form_map_method)).parse(input)?;
    Ok((input, IfrFormMap {
        FormId: fid,
        Methods: mv,
    }))
}

//0x5E => IfrOpcode::Catenate

//
//0x5F => IfrOpcode::Guid
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrGuid<'a> {
    pub Guid: Guid,
    pub Data: &'a [u8],
}

pub fn ifr_guid(input: &[u8]) -> nom8::IResult<&[u8], IfrGuid<'_>> {
    let (input, g) = guid(input)?;
    let d = input; // rest
    Ok((&input[input.len()..], IfrGuid { Guid: g, Data: d }))
}

// EDK2 GUID types
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrEdk2ExtendOpCode {
    Label,
    Banner,
    Timeout,
    Class,
    SubClass,
    Unknown(u8),
}

impl From<u8> for IfrEdk2ExtendOpCode {
    fn from(n: u8) -> IfrEdk2ExtendOpCode {
        match n {
            0x00 => IfrEdk2ExtendOpCode::Label,
            0x01 => IfrEdk2ExtendOpCode::Banner,
            0x02 => IfrEdk2ExtendOpCode::Timeout,
            0x03 => IfrEdk2ExtendOpCode::Class,
            0x04 => IfrEdk2ExtendOpCode::SubClass,
            _ => IfrEdk2ExtendOpCode::Unknown(n),
        }
    }
}

pub const IFR_TIANO_GUID: Guid = Guid {
    data1: 0xf0b1735,
    data2: 0x87a0,
    data3: 0x4193,
    data4: [0xb2, 0x66, 0x53, 0x8c, 0x38, 0xaf, 0x48, 0xce],
};

#[derive(Debug, PartialEq, Eq)]
pub struct IfrGuidEdk2<'a> {
    pub ExtendedOpCode: IfrEdk2ExtendOpCode,
    pub Data: &'a [u8],
}

pub fn ifr_guid_edk2(input: &[u8]) -> nom8::IResult<&[u8], IfrGuidEdk2<'_>> {
    let (input, e) = nom8::number::complete::le_u8(input)?;
    let d = input; // rest
    Ok((&input[input.len()..], IfrGuidEdk2 {
        ExtendedOpCode: IfrEdk2ExtendOpCode::from(e),
        Data: d
    }))
}
// Label, Timeout, Class and Subclass all have one u16 as Data

#[derive(Debug, PartialEq, Eq)]
pub struct IfrGuidEdk2Banner {
    pub TitleId: u16,
    pub LineNumber: u16,
    pub Alignment: u8,
}

pub fn ifr_guid_edk2_banner(input: &[u8]) -> nom8::IResult<&[u8], IfrGuidEdk2Banner> {
    let (input, t) = nom8::number::complete::le_u16(input)?;
    let (input, l) = nom8::number::complete::le_u16(input)?;
    let (input, a) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrGuidEdk2Banner {
        TitleId: t,
        LineNumber: l,
        Alignment: a
    }))
}

//EDK1 GUID types
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum IfrEdkExtendOpCode {
    OptionKey,
    VarEqName,
    Unknown(u8),
}

impl From<u8> for IfrEdkExtendOpCode {
    fn from(n: u8) -> IfrEdkExtendOpCode {
        match n {
            0x00 => IfrEdkExtendOpCode::OptionKey,
            0x01 => IfrEdkExtendOpCode::VarEqName,
            _ => IfrEdkExtendOpCode::Unknown(n),
        }
    }
}

pub const IFR_FRAMEWORK_GUID: Guid = Guid {
    data1: 0x31ca5d1a,
    data2: 0xd511,
    data3: 0x4931,
    data4: [0xb7, 0x82, 0xae, 0x6b, 0x2b, 0x17, 0x8c, 0xd7],
};

#[derive(Debug, PartialEq, Eq)]
pub struct IfrGuidEdk<'a> {
    pub ExtendedOpCode: IfrEdkExtendOpCode,
    pub QuestionId: u16,
    pub Data: &'a [u8],
}

pub fn ifr_guid_edk(input: &[u8]) -> nom8::IResult<&[u8], IfrGuidEdk<'_>> {
    let (input, e) = nom8::number::complete::le_u8(input)?;
    let (input, t) = nom8::number::complete::le_u16(input)?;
    let d = input; // rest
    Ok((&input[input.len()..], IfrGuidEdk {
        ExtendedOpCode: IfrEdkExtendOpCode::from(e),
        QuestionId: t,
        Data: d,
    }))
}
// VarEqName has NameId as Data

//
//0x60 => IfrOpcode::Security
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrSecurity {
    pub Guid: Guid,
}

pub fn ifr_security(input: &[u8]) -> nom8::IResult<&[u8], IfrSecurity> {
    let (input, g) = guid(input)?;
    Ok((input, IfrSecurity { Guid: g }))
}

//0x61 => IfrOpcode::ModalTag

//
//0x62 => IfrOpcode::RefreshId
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrRefreshId {
    pub Guid: Guid,
}

pub fn ifr_refresh_id(input: &[u8]) -> nom8::IResult<&[u8], IfrRefreshId> {
    let (input, g) = guid(input)?;
    Ok((input, IfrRefreshId { Guid: g }))
}

//
//0x63 => IfrOpcode::WarningIf
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrWarningIf {
    pub WarningStringId: u16,
    pub Timeout: u8,
}

pub fn ifr_warning_if(input: &[u8]) -> nom8::IResult<&[u8], IfrWarningIf> {
    let (input, wsid) = nom8::number::complete::le_u16(input)?;
    let (input, t) = nom8::number::complete::le_u8(input)?;
    Ok((input, IfrWarningIf {
        WarningStringId: wsid,
        Timeout: t,
    }))
}

//
//0x64 => IfrOpcode::Match2
//
#[derive(Debug, PartialEq, Eq)]
pub struct IfrMatch2 {
    pub Guid: Guid,
}

pub fn ifr_match_2(input: &[u8]) -> nom8::IResult<&[u8], IfrMatch2> {
    let (input, g) = guid(input)?;
    Ok((input, IfrMatch2 { Guid: g }))
}

//
// Phase 1: parsing moved out of main.rs (behavior preserved)
//
pub fn sibt_skip2(input: &[u8]) -> nom8::IResult<&[u8], u16> {
    let (input, v) = nom8::number::complete::le_u16(input)?;
    Ok((input, v))
}

pub fn sibt_skip1(input: &[u8]) -> nom8::IResult<&[u8], u16> {
    let (input, v) = nom8::number::complete::le_u8(input)?;
    Ok((input, v as u16))
}

pub fn edk_name_id(input: &[u8]) -> nom8::IResult<&[u8], u16> {
    let (input, lo) = nom8::number::complete::le_u8(input)?;
    let (input, hi) = nom8::number::complete::le_u8(input)?;
    Ok((input, hi as u16 * 100 + lo as u16))
}

// Phase 1: SIBT consumer moved out of main.rs (behavior preserved)
pub fn sibt_string_map(sibt_blocks: &[HiiSibtBlock]) -> HashMap<u16, String> {
    let mut string_id_map = HashMap::new();
        string_id_map.insert(0_u16, String::new());
        let mut current_string_index = 1;
        for block in sibt_blocks {
            match block.Type {
                // 0x00: End
                HiiSibtType::End => {}
                // 0x10: StringScsu
                HiiSibtType::StringScsu => {
                    if let Ok((_, string)) =
                        sibt_string_scsu(block.data_or_empty())
                    {
                        string_id_map.insert(current_string_index, string);
                        current_string_index = current_string_index.wrapping_add(1);
                    }
                }
                // 0x11: StringScsuFont
                HiiSibtType::StringScsuFont => {
                    if let Ok((_, string)) =
                        sibt_string_scsu_font(block.data_or_empty())
                    {
                        string_id_map.insert(current_string_index, string);
                        current_string_index = current_string_index.wrapping_add(1);
                    }
                }
                // 0x12: StringsScsu
                HiiSibtType::StringsScsu => {
                    if let Ok((_, strings)) =
                        sibt_strings_scsu(block.data_or_empty())
                    {
                        for string in strings {
                            string_id_map.insert(current_string_index, string);
                            current_string_index = current_string_index.wrapping_add(1);
                        }
                    }
                }
                // 0x13: StringsScsuFont
                HiiSibtType::StringsScsuFont => {
                    if let Ok((_, strings)) =
                        sibt_strings_scsu_font(block.data_or_empty())
                    {
                        for string in strings {
                            string_id_map.insert(current_string_index, string);
                            current_string_index = current_string_index.wrapping_add(1);
                        }
                    }
                }
                // 0x14: StringUcs2
                HiiSibtType::StringUcs2 => {
                    if let Ok((_, string)) =
                        sibt_string_ucs2(block.data_or_empty())
                    {
                        string_id_map.insert(current_string_index, string);
                        current_string_index = current_string_index.wrapping_add(1);
                    }
                }
                // 0x15: StringUcs2Font
                HiiSibtType::StringUcs2Font => {
                    if let Ok((_, string)) =
                        sibt_string_ucs2_font(block.data_or_empty())
                    {
                        string_id_map.insert(current_string_index, string);
                        current_string_index = current_string_index.wrapping_add(1);
                    }
                }
                // 0x16: StringsUcs2
                HiiSibtType::StringsUcs2 => {
                    if let Ok((_, strings)) =
                        sibt_strings_ucs2(block.data_or_empty())
                    {
                        for string in strings {
                            string_id_map.insert(current_string_index, string);
                            current_string_index = current_string_index.wrapping_add(1);
                        }
                    }
                }
                // 0x17: StringsUcs2Font
                HiiSibtType::StringsUcs2Font => {
                    if let Ok((_, strings)) =
                        sibt_strings_ucs2_font(block.data_or_empty())
                    {
                        for string in strings {
                            string_id_map.insert(current_string_index, string);
                            current_string_index = current_string_index.wrapping_add(1);
                        }
                    }
                }
                // 0x20: Duplicate
                HiiSibtType::Duplicate => {
                    current_string_index = current_string_index.wrapping_add(1);
                }
                // 0x21: Skip2
                                                HiiSibtType::Skip2 => {
                    if let Ok((_, count)) = sibt_skip2(block.data_or_empty()) {
                        current_string_index = current_string_index.wrapping_add(count);
                    }
                }
                // 0x22: Skip1
                                                HiiSibtType::Skip1 => {
                    if let Ok((_, count)) = sibt_skip1(block.data_or_empty()) {
                        current_string_index = current_string_index.wrapping_add(count);
                    }
                }
                // Blocks below don't have any strings nor can they influence current_string_index
                // No need to parse them here
                // 0x30: Ext1
                HiiSibtType::Ext1 => {}
                // 0x31: Ext2
                HiiSibtType::Ext2 => {}
                // 0x32: Ext4
                HiiSibtType::Ext4 => {}
                // Unknown SIBT block is impossible, because parsing will fail on it due to it's unknown length
                HiiSibtType::Unknown(_) => {}
            }
        }

    string_id_map
}
#[cfg(test)]
mod sibt_tests {
    use super::*;

    #[test]
    fn sibt_0x11_data_includes_font_and_terminator() {
        let block = b"\x11\x07\x41\x42\x00";
        let (_, b) = hii_sibt_block(block).expect("0x11 block should parse");
        assert_eq!(b.Data, Some(&b"\x07\x41\x42\x00"[..]),
            "0x11 Data must be FontIdentifier + full null-terminated string (UEFI 2.11 §33.3.6.2.8)");
    }

    #[test]
    fn sibt_0x12_data_includes_count_and_all_strings() {
        let block = b"\x12\x02\x00\x43\x00\x44\x00";
        let (_, b) = hii_sibt_block(block).expect("0x12 block should parse");
        assert_eq!(b.Data, Some(&b"\x02\x00\x43\x00\x44\x00"[..]),
            "0x12 Data must be StringCount + all strings (UEFI 2.11 §33.3.6.2.9)");
    }

    #[test]
    fn sibt_0x13_arm_exists() {
        let block = b"\x13\x07\x02\x00\x41\x00\x42\x00";
        let result = hii_sibt_block(block);
        assert!(result.is_ok(),
            "0x13 STRINGS_SCSU_FONT must have an arm (UEFI 2.11 Table 33.17); got {:?}", result);
    }
}

#[cfg(test)]
mod sibt_ext_tests {
    use super::*;

    #[test]
    fn sibt_ext1_data_includes_header_bytes() {
        // Ext1: BlockType2(u8) + length(u8) + payload — UEFI 2.11 §33.3.6.2.3.
        // Judge ruling: Length is the WHOLE block size (spec text + EDK2 FindStringBlock),
        // so this well-formed block is 8 bytes with Length = 8 and 5 payload bytes.
        let block = b"\x30\x01\x08\xaa\xbb\xcc\xdd\xee";
        let (rest, b) = hii_sibt_block(block).expect("Ext1 block should parse");
        assert!(rest.is_empty(), "stream must advance exactly Length (8) bytes");
        assert_eq!(b.Data, Some(&b"\x01\x08\xaa\xbb\xcc\xdd\xee"[..]),
            "Ext1 Data must be Length-1 bytes: BlockType2 + length + full payload (§33.3.6.2.3)");
    }

    #[test]
    fn sibt_skip2_overflow_wraps_without_panicking() {
        // Debug and release must agree: explicit wrapping instead of a debug-only panic.
        let skip: &[u8] = b"\xff\xff";
        let text: &[u8] = b"\x41\x00";
        let blocks = vec![
            HiiSibtBlock { Type: HiiSibtType::Skip2, Data: Some(skip) },
            HiiSibtBlock { Type: HiiSibtType::StringScsu, Data: Some(text) },
        ];
        let map = sibt_string_map(&blocks);
        assert!(map.values().any(|v| v == "A"), "string after Skip2 must still be recorded");
    }
}

#[cfg(test)]
mod ifr_tests {
    use super::*;

    #[test]
    fn ifr_ref_full_optional_span_yields_device_path_id() {
        // UEFI 2.11 §33.3.8.3.59 REF4: question header (11) + FormId(2) + QuestionId(2)
        // + FormSetId(16) + DevicePath(2) = 33 bytes of op data; optional span = 22 bytes.
        let mut data = vec![0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        data.extend_from_slice(&[0x04, 0x00]);   // FormId
        data.extend_from_slice(&[0x05, 0x00]);   // RefQuestionId
        data.extend_from_slice(&[0xaa; 16]);     // FormSetGuid
        data.extend_from_slice(&[0x06, 0x00]);   // DevicePathId
        let (_, r) = ifr_ref(&data).expect("full REF4 parses");
        assert_eq!(r.DevicePathId, Some(0x0006),
            "22-byte optional span must yield DevicePathId (UEFI 2.11 §33.3.8.3.59); off-by-two fix");
    }

    #[test]
    fn zero_payload_op_data_is_empty_instead_of_panicking() {
        let (_, op) = ifr_operation(b"\x0e\x02").expect("zero-payload op parses");
        assert!(op.Data.is_none());
        assert_eq!(op.data_or_empty(), &[][..],
            "zero-payload op must yield an empty slice, not a panic (Task 3 ruling)");
    }
}

#[cfg(test)]
mod cluster_bc_tests {
    use super::*;

    #[test]
    fn hii_ref_22_byte_span_yields_device_path_string_id() {
        // Optional span QuestionId(2) + FormId(2) + FormSetGuid(16)
        // + DevicePathStringId(2) = 22 bytes (UEFI 2.11 section 33.3.8.3.59).
        let mut data = vec![0x01, 0x00];       // QuestionId
        data.extend_from_slice(&[0x02, 0x00]); // FormId
        data.extend_from_slice(&[0xaa; 16]);   // FormSetGuid
        data.extend_from_slice(&[0x03, 0x00]); // DevicePathStringId
        assert_eq!(data.len(), 22);
        let (_, r) = hii_ref(&data).expect("full 22-byte HII ref span parses");
        assert_eq!(r.QuestionId, Some(0x0001));
        assert_eq!(r.FormId, Some(0x0002));
        assert!(r.FormSetGuid.is_some());
        assert_eq!(r.DevicePathStringId, Some(0x0003),
            "22-byte optional span must yield DevicePathStringId; off-by-two fix (was 24)");
    }
}

#[cfg(test)]
mod cluster_d_tests {
    use super::*;

    fn tiano_guid_bytes() -> Vec<u8> {
        // IFR_TIANO_GUID, little-endian serialization
        vec![0x35, 0x17, 0x0b, 0x0f, 0xa0, 0x87, 0x93, 0x41,
             0xb2, 0x66, 0x53, 0x8c, 0x38, 0xaf, 0x48, 0xce]
    }

    fn framework_guid_bytes() -> Vec<u8> {
        // IFR_FRAMEWORK_GUID, little-endian serialization
        vec![0x1a, 0x5d, 0xca, 0x31, 0x11, 0xd5, 0x31, 0x49,
             0xb7, 0x82, 0xae, 0x6b, 0x2b, 0x17, 0x8c, 0xd7]
    }

    #[test]
    fn guid_bytes_match_constants() {
        // Self-check of the hand-serialized GUIDs used by the other tests.
        let tiano = tiano_guid_bytes();
        let (rest, g) = guid(&tiano).expect("tiano guid parses");
        assert!(rest.is_empty());
        assert_eq!(g, IFR_TIANO_GUID);
        let framework = framework_guid_bytes();
        let (rest, g) = guid(&framework).expect("framework guid parses");
        assert!(rest.is_empty());
        assert_eq!(g, IFR_FRAMEWORK_GUID);
    }

    #[test]
    fn tiano_label_timeout_class_subclass() {
        // Label (ext op 0x00) with 2-byte data -> Some(hi*100+lo)
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x00, 0x05, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).expect("label parses");
        assert_eq!(p.Guid, IFR_TIANO_GUID);
        assert_eq!(p.Ext, IfrGuidExt::Edk2Label(Some(5)));
        // Same op with 1-byte data -> None (old main.rs: done=false, fallback)
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x00, 0x05]);
        let (_, p) = ifr_guid_parsed(&input).expect("short label parses");
        assert_eq!(p.Ext, IfrGuidExt::Edk2Label(None));
        // Timeout (0x02), Class (0x03), SubClass (0x04)
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x02, 0x07, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Timeout(Some(7)));
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x03, 0x08, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Class(Some(8)));
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x04, 0x09, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2SubClass(Some(9)));
    }

    #[test]
    fn tiano_banner_and_failures() {
        // Banner (ext op 0x01): TitleId u16, LineNumber u16, Alignment u8
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x01, 0x34, 0x12, 0x02, 0x00, 0x03]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Banner(IfrGuidEdk2Banner {
            TitleId: 0x1234,
            LineNumber: 2,
            Alignment: 3,
        }));
        // Truncated banner -> Edk2Unknown (old main.rs: done=false, fallback)
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x01, 0x34, 0x12]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Unknown);
        // Unknown extended op -> Edk2Unknown
        let mut input = tiano_guid_bytes();
        input.extend_from_slice(&[0x99, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Unknown);
        // Empty extended data -> Edk2Unknown (ifr_guid_edk2 needs 1 byte)
        let input = tiano_guid_bytes();
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Edk2Unknown);
        assert_eq!(p.Data, &[][..]);
    }

    #[test]
    fn framework_option_key_and_var_eq_name() {
        // OptionKey (ext op 0x00): QuestionId u16 then raw Data
        let mut input = framework_guid_bytes();
        input.extend_from_slice(&[0x00, 0x07, 0x00, 0xaa, 0xbb]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::EdkOptionKey {
            QuestionId: 7,
            Data: &[0xaa, 0xbb][..],
        });
        // VarEqName (0x01) with 2-byte data -> Some(name_id)
        let mut input = framework_guid_bytes();
        input.extend_from_slice(&[0x01, 0x07, 0x00, 0x05, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::EdkVarEqName {
            QuestionId: 7,
            NameId: Some(5),
        });
        // VarEqName with 3-byte data -> None (old main.rs: done=false)
        let mut input = framework_guid_bytes();
        input.extend_from_slice(&[0x01, 0x07, 0x00, 0x05, 0x00, 0x99]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::EdkVarEqName {
            QuestionId: 7,
            NameId: None,
        });
        // Unknown ext op -> EdkUnknown
        let mut input = framework_guid_bytes();
        input.extend_from_slice(&[0x77, 0x07, 0x00]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::EdkUnknown);
    }

    #[test]
    fn other_guid_and_short_input() {
        let mut input = vec![0x00; 16];
        input.extend_from_slice(&[0x01, 0x02]);
        let (_, p) = ifr_guid_parsed(&input).unwrap();
        assert_eq!(p.Ext, IfrGuidExt::Other);
        assert_eq!(p.Data, &[0x01, 0x02][..]);
        // Fewer than 16 bytes: the GUID itself cannot be parsed.
        assert!(ifr_guid_parsed(&[0x00; 8]).is_err());
    }
}

// Phase 3 Cluster D: 0x5F GUID extended-data dispatch moved out of main.rs.
// main.rs keeps only formatting and string-id collection decisions.
// Semantics preserved from the two old main.rs sites (see cluster_d_tests):
// edk_name_id was only ever called when Data.len() == 2 and then unwrapped;
// Banner/Label/Timeout/Class/SubClass/VarEqName only "succeeded" (done=true)
// under the same conditions encoded by the variants below.
#[derive(Debug, PartialEq, Eq)]
pub enum IfrGuidExt<'a> {
    /// Neither IFR_TIANO_GUID nor IFR_FRAMEWORK_GUID.
    Other,
    /// TIANO GUID, Banner extended op, banner parsed successfully.
    Edk2Banner(IfrGuidEdk2Banner),
    /// TIANO GUID, Label extended op: Some(name_id) only when Data.len() == 2.
    Edk2Label(Option<u16>),
    Edk2Timeout(Option<u16>),
    Edk2Class(Option<u16>),
    Edk2SubClass(Option<u16>),
    /// TIANO GUID but the extended header/banner did not parse or the extended
    /// op code is unknown (old main.rs: done stayed false -> generic fallback).
    Edk2Unknown,
    /// FRAMEWORK GUID, OptionKey extended op (always "done" in old main.rs).
    EdkOptionKey { QuestionId: u16, Data: &'a [u8] },
    /// FRAMEWORK GUID, VarEqName: NameId is Some only when Data.len() == 2.
    EdkVarEqName { QuestionId: u16, NameId: Option<u16> },
    /// FRAMEWORK GUID but the extended header did not parse or the op is unknown.
    EdkUnknown,
}

#[derive(Debug, PartialEq, Eq)]
pub struct IfrGuidParsed<'a> {
    pub Guid: Guid,
    /// Raw bytes after the 16-byte GUID (old main.rs generic fallback print).
    pub Data: &'a [u8],
    pub Ext: IfrGuidExt<'a>,
}

fn edk_name_id_if_len2(data: &[u8]) -> Option<u16> {
    // Old main.rs called edk_name_id(...).unwrap() only inside
    // `if data.len() == 2`; with exactly two bytes the parse cannot fail, so
    // this is panic-free and output-identical.
    if data.len() == 2 {
        if let Ok((_, id)) = edk_name_id(data) {
            return Some(id);
        }
    }
    None
}

pub fn ifr_guid_parsed(input: &[u8]) -> nom8::IResult<&[u8], IfrGuidParsed<'_>> {
    let (rest, g) = ifr_guid(input)?;
    let ext = match g.Guid {
        IFR_TIANO_GUID => match ifr_guid_edk2(g.Data) {
            Ok((_, e)) => match e.ExtendedOpCode {
                IfrEdk2ExtendOpCode::Banner => match ifr_guid_edk2_banner(e.Data) {
                    Ok((_, b)) => IfrGuidExt::Edk2Banner(b),
                    Err(_) => IfrGuidExt::Edk2Unknown,
                },
                IfrEdk2ExtendOpCode::Label => IfrGuidExt::Edk2Label(edk_name_id_if_len2(e.Data)),
                IfrEdk2ExtendOpCode::Timeout => IfrGuidExt::Edk2Timeout(edk_name_id_if_len2(e.Data)),
                IfrEdk2ExtendOpCode::Class => IfrGuidExt::Edk2Class(edk_name_id_if_len2(e.Data)),
                IfrEdk2ExtendOpCode::SubClass => IfrGuidExt::Edk2SubClass(edk_name_id_if_len2(e.Data)),
                IfrEdk2ExtendOpCode::Unknown(_) => IfrGuidExt::Edk2Unknown,
            },
            Err(_) => IfrGuidExt::Edk2Unknown,
        },
        IFR_FRAMEWORK_GUID => match ifr_guid_edk(g.Data) {
            Ok((_, e)) => match e.ExtendedOpCode {
                IfrEdkExtendOpCode::OptionKey => IfrGuidExt::EdkOptionKey {
                    QuestionId: e.QuestionId,
                    Data: e.Data,
                },
                IfrEdkExtendOpCode::VarEqName => IfrGuidExt::EdkVarEqName {
                    QuestionId: e.QuestionId,
                    NameId: edk_name_id_if_len2(e.Data),
                },
                IfrEdkExtendOpCode::Unknown(_) => IfrGuidExt::EdkUnknown,
            },
            Err(_) => IfrGuidExt::EdkUnknown,
        },
        _ => IfrGuidExt::Other,
    };
    Ok((rest, IfrGuidParsed {
        Guid: g.Guid,
        Data: g.Data,
        Ext: ext,
    }))
}

#[cfg(test)]
mod task6_tests {
    use super::*;

    #[test]
    fn form_candidate_len5_clean_err() {
        // len_raw = 0x0200_0005: form-package type bits, len = 5.
        // Old arithmetic: len - 0x04 - 0x01 - 0x02 = 5 - 7 underflows.
        let data = [0x05, 0x00, 0x00, 0x02, 0x0E];
        assert!(hii_form_package_candidate(&data).is_err(),
            "len 5 must be a clean Err, not an underflow panic (Task 6)");
    }

    #[test]
    fn form_candidate_len6_clean_err() {
        let data = [0x06, 0x00, 0x00, 0x02, 0x0E, 0x00];
        assert!(hii_form_package_candidate(&data).is_err(),
            "len 6 must be a clean Err, not an underflow panic (Task 6)");
    }

    #[test]
    fn form_candidate_valid_minimal_len7_parses() {
        // len = 7 = header(4) + FormSet op(1) + End(2); skip = 0 and the last
        // two bytes must be le_u16 0x0229 (End op 0x29 with length 0x02).
        let data = [0x07, 0x00, 0x00, 0x02, 0x0E, 0x29, 0x02];
        let (rest, cand) = hii_form_package_candidate(&data).expect("len 7 candidate parses");
        assert_eq!(cand.len(), 7);
        assert!(rest.is_empty());
    }
}

#[cfg(test)]
mod ext_tests {
    use super::*;

    fn ext_block(kind: u8, width: usize, payload: &[u8]) -> Vec<u8> {
        // Well-formed per §33.3.6.2.3 + EDK2: Length = WHOLE block size.
        let total = 1 + 1 + width + payload.len();
        let mut v = vec![kind, 0x10];
        match width {
            1 => v.push(total as u8),
            2 => v.extend_from_slice(&(total as u16).to_le_bytes()),
            _ => v.extend_from_slice(&(total as u32).to_le_bytes()),
        }
        v.extend_from_slice(payload);
        v
    }

    fn check_ext(kind: u8, width: usize) {
        let payload = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut block = ext_block(kind, width, &payload);
        let total = block.len();
        block.extend_from_slice(&[0x10, 0x41, 0x00]); // following SCSU "A"
        let (rest, b) = hii_sibt_block(&block).expect("ext block parses");
        assert_eq!(b.Data.as_ref().map(|d| d.len()), Some(total - 1),
            "Data must be Length-1 bytes after BlockType");
        assert_eq!(block.len() - rest.len(), total,
            "stream must advance exactly Length bytes (spec + EDK2)");
        let (rest2, b2) = hii_sibt_block(rest).expect("following block must still parse");
        assert_eq!(b2.Type, HiiSibtType::StringScsu);
        assert!(rest2.is_empty());
    }

    #[test]
    fn ext1_advances_exactly_length() { check_ext(0x30, 1); }

    #[test]
    fn ext2_advances_exactly_length() { check_ext(0x31, 2); }

    #[test]
    fn ext4_advances_exactly_length() { check_ext(0x32, 4); }

    #[test]
    fn ext_short_length_is_clean_err_not_panic() {
        // Length smaller than its own headers must be a clean Err, never a panic.
        // Surplus trailing bytes ensure the CURRENT code would parse Ok (take(l)
        // succeeds), so this test distinguishes the guard from input exhaustion.
        let surplus = [0xAA; 16];
        let mut b1 = vec![0x30, 0x10, 0x02];
        b1.extend_from_slice(&surplus);
        assert!(hii_sibt_block(&b1).is_err(), "ext1 len 2 < 3");
        let mut b2 = vec![0x31, 0x10, 0x03, 0x00];
        b2.extend_from_slice(&surplus);
        assert!(hii_sibt_block(&b2).is_err(), "ext2 len 3 < 4");
        let mut b4 = vec![0x32, 0x10, 0x05, 0x00, 0x00, 0x00];
        b4.extend_from_slice(&surplus);
        assert!(hii_sibt_block(&b4).is_err(), "ext4 len 5 < 6");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn sibt_string_map_tolerates_none_data_without_panicking() {
        // R1-F2 hardening: manually constructed non-End blocks with Data=None
        // must not panic the consumer (previously block.Data.unwrap() panicked).
        let blocks = vec![
            HiiSibtBlock { Type: HiiSibtType::StringScsu, Data: None },
            HiiSibtBlock { Type: HiiSibtType::StringsUcs2, Data: None },
            HiiSibtBlock { Type: HiiSibtType::Skip2, Data: None },
            HiiSibtBlock { Type: HiiSibtType::Skip1, Data: None },
            HiiSibtBlock { Type: HiiSibtType::End, Data: None },
        ];
        let map = sibt_string_map(&blocks);
        assert_eq!(map.get(&0).map(|s| s.as_str()), Some(""),
            "string id 0 is always the empty string");
        assert_eq!(map.len(), 1, "no strings can be recovered from None payloads");
    }
}

#[cfg(test)]
mod endterm_ruling_tests {
    // Judge ruling 2026-12-28 "a - terminate at end": the SIBT walk terminates
    // at the first EFI_HII_SIBT_END block (UEFI 2.11 §33.3.6.2 + the in-image
    // Insyde HiiDatabaseDxe walk). RED watched pre-fix, GREEN after.
    use super::*;

    fn ucs2_block(ch: u8) -> Vec<u8> {
        let mut v = vec![0x14];
        v.extend_from_slice(&(ch as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    #[test]
    fn walk_terminates_at_first_end() {
        let mut input = ucs2_block(b'A');
        input.push(0x00); // END
        input.extend_from_slice(&ucs2_block(b'B'));
        let (rest, blocks) = hii_sibt_blocks(&input).expect("walk must succeed");
        assert_eq!(blocks.len(), 2, "walk must stop at the first END block");
        assert_eq!(blocks[1].Type, HiiSibtType::End);
        assert_eq!(rest.len(), 5, "post-END bytes are returned un-consumed");
    }

    #[test]
    fn walk_string_map_excludes_post_end_strings() {
        let mut input = ucs2_block(b'A');
        input.push(0x00);
        input.extend_from_slice(&ucs2_block(b'B'));
        let (_, blocks) = hii_sibt_blocks(&input).expect("walk must succeed");
        let map = sibt_string_map(&blocks);
        assert_eq!(map.len(), 2, "only id 0 (empty) + the pre-END string");
        assert_eq!(map.get(&1).map(|s| s.as_str()), Some("A"));
        assert!(map.get(&2).is_none(), "post-END string must not be mapped");
    }

    #[test]
    fn walk_first_block_end_stops_immediately() {
        let mut input = vec![0x00];
        input.extend_from_slice(&ucs2_block(b'A'));
        let (rest, blocks) = hii_sibt_blocks(&input).expect("walk must succeed");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].Type, HiiSibtType::End);
        assert_eq!(rest.len(), 5);
    }

    #[test]
    fn walk_partial_ok_preserved_when_later_block_fails() {
        let mut input = ucs2_block(b'A');
        input.push(0x99); // unknown block type
        let (rest, blocks) = hii_sibt_blocks(&input).expect("partial-Ok preserved");
        assert_eq!(blocks.len(), 1);
        assert_eq!(rest.len(), 1);
    }

    #[test]
    fn walk_err_when_first_block_fails() {
        let input = [0x99u8, 0x00, 0x00];
        assert!(hii_sibt_blocks(&input).is_err(), "zero successes must still Err");
    }

    #[test]
    fn walk_degenerate_ext_still_errs() {
        // The vlab carve pattern (EXT1 Length=0) must still be rejected cleanly —
        // protects the 6 intended exit-diff classifications.
        let mut input = vec![0x30, 0x00, 0x00];
        input.extend_from_slice(&[0u8; 16]);
        assert!(hii_sibt_blocks(&input).is_err());
    }
}

#[cfg(test)]
mod phantom_ruling_tests {
    // Judge ruling 2026-12-28 "b - remove phantoms": the UEFI string candidate
    // helper requires StringInfoOffset == HdrSize (EDK2 generator invariant,
    // verified on real packages) and a printable-ASCII language (spec CHAR8[]
    // null-terminated language string) — kills phantoms whose "language" is
    // string-data mojibake. RED watched pre-fix, GREEN after.
    use super::*;

    fn candidate(lang: &[u8; 5], sio: u32) -> Vec<u8> {
        let len: u32 = 0x40;
        let mut v = Vec::new();
        v.extend_from_slice(&((0x04u32 << 24) | len).to_le_bytes());
        v.extend_from_slice(&0x34u32.to_le_bytes()); // HdrSize
        v.extend_from_slice(&sio.to_le_bytes());     // StringInfoOffset
        v.extend_from_slice(&[0u8; 32]);             // LanguageWindow[16]
        v.extend_from_slice(&1u16.to_le_bytes());   // LanguageName
        v.extend_from_slice(lang);                   // 5 language bytes
        v.push(0);                                   // NUL
        v.extend_from_slice(&[0x14, 0x41, 0x00, 0x00, 0x00]); // UCS2 "A"
        v.push(0x00);                                // END
        while v.len() < len as usize {
            v.push(0);
        }
        v
    }

    #[test]
    fn candidate_accepts_wellformed() {
        let c = candidate(b"en-US", 0x34);
        assert!(hii_string_package_candidate(&c).is_ok());
    }

    #[test]
    fn candidate_rejects_sio_ne_hs() {
        let c = candidate(b"en-US", 0x40);
        assert!(
            hii_string_package_candidate(&c).is_err(),
            "StringInfoOffset != HdrSize must be rejected (phantom filter)"
        );
    }

    #[test]
    fn candidate_rejects_non_ascii_language() {
        let c = candidate(&[0x83, 0x48, 0x40, 0x24, 0x8b], 0x34);
        assert!(
            hii_string_package_candidate(&c).is_err(),
            "non-printable-ASCII language must be rejected (phantom filter)"
        );
    }
}

