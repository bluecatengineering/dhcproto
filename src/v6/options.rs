use hickory_proto::{
    rr::Name,
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use alloc::{string::String, vec::Vec};
use core::{cmp::Ordering, net::Ipv6Addr, ops::RangeInclusive};

use crate::v6::{EncodeError, fqdn::ClientFqdn, option_codes::OptionCode};
use crate::{
    decoder::{Decodable, Decoder},
    encoder::{Encodable, Encoder},
    error::{DecodeError, DecodeResult, EncodeResult},
    v6::{MessageType, RelayMessage},
};

// V6 arch types are the same as V4, so just re-export it.
#[doc(inline)]
pub use crate::v4::Architecture;

// server can send multiple IA_NA options to request multiple addresses
// so we must be able to handle multiple of the same option type
// <https://datatracker.ietf.org/doc/html/rfc8415#section-6.6>
// TODO: consider HashMap<OptionCode, TinyVec<DhcpOption>>

/// <https://datatracker.ietf.org/doc/html/rfc8415#section-21>
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DhcpOptions(Vec<DhcpOption>);
// vec maintains sorted on OptionCode

impl DhcpOptions {
    /// construct empty DhcpOptions
    pub fn new() -> Self {
        Self::default()
    }
    /// get the first element matching this option code
    pub fn get(&self, code: OptionCode) -> Option<&DhcpOption> {
        let first = first(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        // get_unchecked?
        self.0.get(first)
    }
    /// get all elements matching this option code
    pub fn get_all(&self, code: OptionCode) -> Option<&[DhcpOption]> {
        let range = range_binsearch(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        Some(&self.0[range])
    }
    /// get the first element matching this option code
    pub fn get_mut(&mut self, code: OptionCode) -> Option<&mut DhcpOption> {
        let first = first(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        self.0.get_mut(first)
    }
    /// get all elements matching this option code
    pub fn get_mut_all(&mut self, code: OptionCode) -> Option<&mut [DhcpOption]> {
        let range = range_binsearch(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        Some(&mut self.0[range])
    }
    /// remove the first element with a matching option code
    pub fn remove(&mut self, code: OptionCode) -> Option<DhcpOption> {
        let first = first(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        Some(self.0.remove(first))
    }
    /// remove all elements with a matching option code
    pub fn remove_all(
        &mut self,
        code: OptionCode,
    ) -> Option<impl Iterator<Item = DhcpOption> + '_> {
        let range = range_binsearch(&self.0, |x| OptionCode::from(x).cmp(&code))?;
        Some(self.0.drain(range))
    }
    /// insert a new option into the list of opts
    pub fn insert(&mut self, opt: DhcpOption) {
        let i = self.0.partition_point(|x| x < &opt);
        self.0.insert(i, opt)
    }
    /// return a reference to an iterator
    pub fn iter(&self) -> impl Iterator<Item = &DhcpOption> {
        self.0.iter()
    }
    /// return a mutable ref to an iterator
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut DhcpOption> {
        self.0.iter_mut()
    }
}

impl IntoIterator for DhcpOptions {
    type Item = DhcpOption;

    type IntoIter = alloc::vec::IntoIter<Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl FromIterator<DhcpOption> for DhcpOptions {
    fn from_iter<T: IntoIterator<Item = DhcpOption>>(iter: T) -> Self {
        let mut opts = iter.into_iter().collect::<Vec<_>>();
        opts.sort_unstable();
        DhcpOptions(opts)
    }
}

/// DHCPv6 option types
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpOption {
    /// 1 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.2>
    ClientId(Vec<u8>), // should duid for this be bytes or string?
    /// 2 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.3>
    ServerId(Vec<u8>),
    /// 3 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.4>
    IANA(IANA),
    /// 4 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.5>
    IATA(IATA),
    /// 5 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.6>
    IAAddr(IAAddr),
    /// 6 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.7>
    ORO(ORO),
    /// 7 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.8>
    Preference(u8),
    /// 8 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.9>
    /// Elapsed time in centiseconds (10 ms resolution)
    ElapsedTime(u16),
    /// 9 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.10>
    RelayMsg(RelayMessage),
    /// 11 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.11>
    Authentication(Authentication),
    /// 12 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.12>
    ServerUnicast(Ipv6Addr),
    /// 13 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.13>
    StatusCode(StatusCode),
    /// 14 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.14>
    RapidCommit,
    /// 15 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.15>
    UserClass(UserClass),
    /// 16 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.16>
    VendorClass(VendorClass),
    /// 17 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.17>
    VendorOpts(VendorOpts),
    /// 18 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.18>
    InterfaceId(Vec<u8>),
    /// 19 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.19>
    ReconfMsg(MessageType),
    /// 20 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.20>
    ReconfAccept,
    /// 23 - <https://datatracker.ietf.org/doc/html/rfc3646>
    DomainNameServers(Vec<Ipv6Addr>),
    /// 24 - <https://datatracker.ietf.org/doc/html/rfc3646>
    DomainSearchList(Vec<Name>),
    /// 25 - <https://datatracker.ietf.org/doc/html/rfc8415#section-21.21>
    IAPD(IAPD),
    /// 26 - <https://datatracker.ietf.org/doc/html/rfc3633#section-10>
    IAPrefix(IAPrefix),
    InformationRefreshTime(u32),
    /// 56 - <https://datatracker.ietf.org/doc/html/rfc5908>
    NtpServer(Vec<NtpSuboption>),
    /// 61 - <https://datatracker.ietf.org/doc/html/rfc5970#section-3.3>
    ClientArchType(Vec<Architecture>),
    /// 39 - <https://datatracker.ietf.org/doc/html/rfc4704#section-4>
    ClientFqdn(ClientFqdn),

    // SolMaxRt(u32),
    // InfMaxRt(u32),
    // LqQuery(_),
    // ClientData(_),
    // CltTime(_),
    // LqRelayData(_),
    // LqClientLink(_),
    // RelayId(_),
    // LinkAddress(_),
    /// An unknown or unimplemented option type
    Unknown(UnknownOption),
}

impl PartialOrd for DhcpOption {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DhcpOption {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        OptionCode::from(self).cmp(&OptionCode::from(other))
    }
}

/// wrapper around interface id
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InterfaceId {
    pub id: String,
}

/// vendor options
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorOpts {
    pub num: u32,
    // encapsulated options values
    pub opts: DhcpOptions,
}

/// vendor class
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VendorClass {
    pub num: u32,
    pub data: Vec<Vec<u8>>,
    // each item in data is [len (2 bytes) | data]
}

/// user class
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserClass {
    pub data: Vec<Vec<u8>>,
    // each item in data is [len (2 bytes) | data]
}

#[inline]
fn decode_data(decoder: &'_ mut Decoder<'_>) -> Vec<Vec<u8>> {
    let mut data = Vec::new();
    while let Ok(len) = decoder.read_u16() {
        // if we can read the len and the string
        match decoder.read_slice(len as usize) {
            Ok(s) => data.push(s.to_vec()),
            // push, otherwise stop
            _ => break,
        }
    }
    data
}

/// Server Unicast
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatusCode {
    pub status: Status,
    // 2 + len
    pub msg: String,
}

/// Status code for Server Unicast
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Status(pub u16);

#[allow(non_upper_case_globals)]
impl Status {
    pub const Success: Self = Self(0);
    pub const UnspecFail: Self = Self(1);
    pub const NoAddrsAvail: Self = Self(2);
    pub const NoBinding: Self = Self(3);
    pub const NotOnLink: Self = Self(4);
    pub const UseMulticast: Self = Self(5);
    pub const NoPrefixAvail: Self = Self(6);
    pub const UnknownQueryType: Self = Self(7);
    pub const MalformedQuery: Self = Self(8);
    pub const NotConfigured: Self = Self(9);
    pub const NotAllowed: Self = Self(10);
    pub const QueryTerminated: Self = Self(11);
    pub const DataMissing: Self = Self(12);
    pub const CatchUpComplete: Self = Self(13);
    pub const NotSupported: Self = Self(14);
    pub const TLSConnectionRefused: Self = Self(15);
    pub const AddressInUse: Self = Self(16);
    pub const ConfigurationConflict: Self = Self(17);
    pub const MissingBindingInformation: Self = Self(18);
    pub const OutdatedBindingInformation: Self = Self(19);
    pub const ServerShuttingDown: Self = Self(20);
    pub const DNSUpdateNotSupported: Self = Self(21);
    pub const ExcessiveTimeSkew: Self = Self(22);
}

impl From<u16> for Status {
    fn from(n: u16) -> Self {
        Self(n)
    }
}

impl From<Status> for u16 {
    fn from(n: Status) -> Self {
        n.0
    }
}

/// Authentication
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Authentication {
    pub proto: u8,
    pub algo: u8,
    pub rdm: u8,
    pub replay_detection: u64,
    // 11 + len
    pub info: Vec<u8>,
}

impl Decodable for Authentication {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        let len = decoder.buffer().len();
        Ok(Authentication {
            proto: decoder.read_u8()?,
            algo: decoder.read_u8()?,
            rdm: decoder.read_u8()?,
            replay_detection: decoder.read_u64()?,
            info: decoder.read_slice(len - 11)?.to_vec(),
        })
    }
}

/// Option Request Option
/// <https://datatracker.ietf.org/doc/html/rfc8415#section-21.7>
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ORO {
    // 2 * num opts
    pub opts: Vec<OptionCode>,
}

impl Decodable for ORO {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        let len = decoder.buffer().len();
        Ok(ORO {
            opts: {
                decoder
                    .read_slice(len)?
                    .chunks_exact(2)
                    // TODO: use .array_chunks::<2>() when stable
                    .map(|code| OptionCode::from(u16::from_be_bytes([code[0], code[1]])))
                    .collect()
            },
        })
    }
}

/// Identity Association for Temporary Addresses
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IATA {
    pub id: u32,
    // 4 + opts.len()
    // should this be Vec<DhcpOption> ?
    // the RFC suggests it 'encapsulates options'
    pub opts: DhcpOptions,
}

impl Decodable for IATA {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        Ok(IATA {
            id: decoder.read_u32()?,
            opts: DhcpOptions::decode(decoder)?,
        })
    }
}

/// Identity Association for Non-Temporary Addresses
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IANA {
    pub id: u32,
    pub t1: u32,
    pub t2: u32,
    // 12 + opts.len()
    pub opts: DhcpOptions,
}

impl Decodable for IANA {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        Ok(IANA {
            id: decoder.read_u32()?,
            t1: decoder.read_u32()?,
            t2: decoder.read_u32()?,
            opts: DhcpOptions::decode(decoder)?,
        })
    }
}

/// Identity Association Prefix Delegation
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IAPD {
    pub id: u32,
    pub t1: u32,
    pub t2: u32,
    // 12 + opts.len()
    pub opts: DhcpOptions,
}

impl Decodable for IAPD {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        Ok(IAPD {
            id: decoder.read_u32()?,
            t1: decoder.read_u32()?,
            t2: decoder.read_u32()?,
            opts: DhcpOptions::decode(decoder)?,
        })
    }
}

/// Identity Association Prefix Delegation Prefix Option
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IAPrefix {
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub prefix_len: u8,
    pub prefix_ip: Ipv6Addr,
    // 25 + opts.len()
    pub opts: DhcpOptions,
}

impl Decodable for IAPrefix {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        Ok(IAPrefix {
            preferred_lifetime: decoder.read_u32()?,
            valid_lifetime: decoder.read_u32()?,
            prefix_len: decoder.read_u8()?,
            prefix_ip: decoder.read::<16>()?.into(),
            opts: DhcpOptions::decode(decoder)?,
        })
    }
}

/// Identity Association Address
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IAAddr {
    pub addr: Ipv6Addr,
    pub preferred_life: u32,
    pub valid_life: u32,
    // 24 + opts.len()
    // should this be DhcpOptions ?
    // the RFC suggests it 'encapsulates options'
    pub opts: DhcpOptions,
}

impl Decodable for IAAddr {
    fn decode(decoder: &'_ mut Decoder<'_>) -> DecodeResult<Self> {
        Ok(IAAddr {
            addr: decoder.read::<16>()?.into(),
            preferred_life: decoder.read_u32()?,
            valid_life: decoder.read_u32()?,
            opts: DhcpOptions::decode(decoder)?,
        })
    }
}

#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtpSuboption {
    ServerAddress(Ipv6Addr),
    MulticastAddress(Ipv6Addr),
    FQDN(Name),
}

impl Decodable for NtpSuboption {
    fn decode(decoder: &mut Decoder<'_>) -> DecodeResult<Self> {
        let code = decoder.read_u16()?;
        match code {
            1 | 2 => {
                let len = decoder.read_u16()?;
                if len != 16 {
                    return Err(super::DecodeError::NotEnoughBytes);
                }
                let addr: Ipv6Addr = decoder.read::<16>()?.into();
                let option = if addr.is_multicast() {
                    NtpSuboption::MulticastAddress(addr)
                } else {
                    NtpSuboption::ServerAddress(addr)
                };
                Ok(option)
            }
            3 => {
                let len = decoder.read_u16()? as _;
                let mut name_decoder = BinDecoder::new(decoder.read_slice(len)?);
                Ok(NtpSuboption::FQDN(Name::read(&mut name_decoder)?))
            }
            code => Err(super::DecodeError::InvalidData(
                code as u32,
                "invalid ntp suboption code",
            )),
        }
    }
}

impl Encodable for NtpSuboption {
    fn encode(&self, e: &mut Encoder<'_>) -> EncodeResult<()> {
        match self {
            NtpSuboption::ServerAddress(addr) | NtpSuboption::MulticastAddress(addr) => {
                let code = if addr.is_multicast() { 2 } else { 1 };
                e.write_u16(code)?;
                e.write_u16(16)?;
                e.write::<16>(addr.octets())?;
            }
            NtpSuboption::FQDN(name) => {
                let mut buf = Vec::new();
                let mut name_encoder = BinEncoder::new(&mut buf);
                name.emit(&mut name_encoder)?;
                e.write_u16(3)?;
                e.write_u16(buf.len() as _)?;
                e.write_slice(&buf)?;
            }
        }
        Ok(())
    }
}

/// fallback for options not yet implemented
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnknownOption {
    pub(crate) code: u16,
    pub(crate) data: Vec<u8>,
}

impl UnknownOption {
    pub fn new(code: OptionCode, data: Vec<u8>) -> Self {
        Self {
            code: code.into(),
            data,
        }
    }
    /// return the option code
    pub fn code(&self) -> OptionCode {
        self.code.into()
    }
    /// return the data for this option
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    /// consume option into its components
    pub fn into_parts(self) -> (OptionCode, Vec<u8>) {
        (self.code.into(), self.data)
    }
}

impl Decodable for DhcpOptions {
    fn decode(decoder: &mut Decoder<'_>) -> DecodeResult<Self> {
        let mut opts = Vec::new();
        while let Ok(opt) = DhcpOption::decode(decoder) {
            opts.push(opt);
        }
        // sorts by OptionCode
        opts.sort_unstable();
        Ok(DhcpOptions(opts))
    }
}

impl Encodable for DhcpOptions {
    fn encode(&self, e: &'_ mut Encoder<'_>) -> EncodeResult<()> {
        self.0.iter().try_for_each(|opt| opt.encode(e))
    }
}

impl Decodable for DhcpOption {
    fn decode(decoder: &mut Decoder<'_>) -> DecodeResult<Self> {
        let raw_code = decoder.read_u16()?;
        let code = raw_code.into();
        let len = decoder.read_u16()? as usize;
        // Slice the option payload up front so that decoding can never read
        // past the declared option length or leave interior bytes behind in
        // the enclosing packet.
        let opt_buf = decoder.read_slice(len)?;
        let mut dec = Decoder::new(opt_buf);
        let opt = match code {
            OptionCode::ClientId => DhcpOption::ClientId(dec.read_slice(len)?.to_vec()),
            OptionCode::ServerId => DhcpOption::ServerId(dec.read_slice(len)?.to_vec()),
            OptionCode::IANA => DhcpOption::IANA(IANA::decode(&mut dec)?),
            OptionCode::IATA => DhcpOption::IATA(IATA::decode(&mut dec)?),
            OptionCode::IAAddr => DhcpOption::IAAddr(IAAddr::decode(&mut dec)?),
            OptionCode::ORO => DhcpOption::ORO(ORO::decode(&mut dec)?),
            OptionCode::Preference => DhcpOption::Preference(dec.read_u8()?),
            OptionCode::ElapsedTime => DhcpOption::ElapsedTime(dec.read_u16()?),
            OptionCode::RelayMsg => DhcpOption::RelayMsg(RelayMessage::decode(&mut dec)?),
            OptionCode::Authentication => {
                DhcpOption::Authentication(Authentication::decode(&mut dec)?)
            }
            OptionCode::ServerUnicast => DhcpOption::ServerUnicast(dec.read::<16>()?.into()),
            OptionCode::StatusCode => DhcpOption::StatusCode(StatusCode {
                status: dec.read_u16()?.into(),
                msg: dec.read_string(dec.buffer().len())?,
            }),
            OptionCode::RapidCommit => DhcpOption::RapidCommit,
            OptionCode::UserClass => DhcpOption::UserClass(UserClass {
                data: decode_data(&mut dec),
            }),
            OptionCode::VendorClass => {
                let num = dec.read_u32()?;
                DhcpOption::VendorClass(VendorClass {
                    num,
                    data: decode_data(&mut dec),
                })
            }
            OptionCode::VendorOpts => DhcpOption::VendorOpts(VendorOpts {
                num: dec.read_u32()?,
                opts: DhcpOptions::decode(&mut dec)?,
            }),
            OptionCode::InterfaceId => DhcpOption::InterfaceId(dec.read_slice(len)?.to_vec()),
            OptionCode::ReconfMsg => DhcpOption::ReconfMsg(dec.read_u8()?.into()),
            OptionCode::ReconfAccept => DhcpOption::ReconfAccept,
            OptionCode::DomainNameServers => DhcpOption::DomainNameServers(dec.read_ipv6s(len)?),
            OptionCode::IAPD => DhcpOption::IAPD(IAPD::decode(&mut dec)?),
            OptionCode::IAPrefix => DhcpOption::IAPrefix(IAPrefix::decode(&mut dec)?),
            OptionCode::DomainSearchList => {
                let slice = dec.read_slice(len)?;
                let mut name_decoder = BinDecoder::new(slice);
                let mut names = Vec::new();
                while name_decoder.index() < slice.len() {
                    // RFC 8415 sec. 10 forbids DNS name compression in DHCPv6 options.
                    if slice[name_decoder.index()] & 0xC0 != 0 {
                        return Err(DecodeError::InvalidData(
                            slice[name_decoder.index()] as u32,
                            "compressed domain name in DHCPv6 DomainSearchList",
                        ));
                    }
                    names.push(
                        Name::read(&mut name_decoder).map_err(DecodeError::DomainDecodeError)?,
                    );
                }
                DhcpOption::DomainSearchList(names)
            }
            OptionCode::NtpServer => {
                let mut suboptions = Vec::new();
                while !dec.buffer().is_empty() {
                    suboptions.push(NtpSuboption::decode(&mut dec)?);
                }
                DhcpOption::NtpServer(suboptions)
            }
            OptionCode::ClientArchType => {
                let num_types = len / 2;
                let mut types = Vec::with_capacity(num_types);
                for _ in 0..num_types {
                    types.push(Architecture(dec.read_u16()?));
                }
                DhcpOption::ClientArchType(types)
            }
            OptionCode::ClientFqdn => DhcpOption::ClientFqdn(ClientFqdn::decode(&mut dec)?),
            // not yet implemented / unknown
            code => DhcpOption::Unknown(UnknownOption {
                code: code.0,
                data: dec.read_slice(len)?.to_vec(),
            }),
        };
        if !dec.buffer().is_empty() {
            return Err(DecodeError::InvalidData(
                raw_code as u32,
                "option length does not match decoded data",
            ));
        }
        Ok(opt)
    }
}
impl Encodable for DhcpOption {
    fn encode(&self, e: &'_ mut Encoder<'_>) -> EncodeResult<()> {
        let code: OptionCode = self.into();
        e.write_u16(code.into())?;
        match self {
            DhcpOption::ClientId(duid) | DhcpOption::ServerId(duid) => {
                e.write_u16(duid.len() as u16)?;
                e.write_slice(duid)?;
            }
            DhcpOption::IANA(IANA { id, t1, t2, opts })
            | DhcpOption::IAPD(IAPD { id, t1, t2, opts }) => {
                // write len
                let mut buf = Vec::new();
                let mut opt_enc = Encoder::new(&mut buf);
                opts.encode(&mut opt_enc)?;
                // buf now has total len
                e.write_u16(12 + buf.len() as u16)?;
                // write data
                e.write_u32(*id)?;
                e.write_u32(*t1)?;
                e.write_u32(*t2)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::IATA(IATA { id, opts }) => {
                // write len
                let mut buf = Vec::new();
                let mut opt_enc = Encoder::new(&mut buf);
                opts.encode(&mut opt_enc)?;
                // buf now has total len
                e.write_u16(4 + buf.len() as u16)?;
                // data
                e.write_u32(*id)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::IAAddr(IAAddr {
                addr,
                preferred_life,
                valid_life,
                opts,
            }) => {
                // write len
                let mut buf = Vec::new();
                let mut opt_enc = Encoder::new(&mut buf);
                opts.encode(&mut opt_enc)?;
                // buf now has total len
                e.write_u16(24 + buf.len() as u16)?;
                // data
                e.write_u128((*addr).into())?;
                e.write_u32(*preferred_life)?;
                e.write_u32(*valid_life)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::ORO(ORO { opts }) => {
                // write len
                e.write_u16(2 * opts.len() as u16)?;
                // data
                for code in opts {
                    e.write_u16(u16::from(*code))?;
                }
            }
            DhcpOption::Preference(pref) => {
                e.write_u16(1)?;
                e.write_u8(*pref)?;
            }
            DhcpOption::ElapsedTime(elapsed) => {
                e.write_u16(2)?;
                e.write_u16(*elapsed)?;
            }
            DhcpOption::RelayMsg(msg) => {
                let mut buf = Vec::new();
                let mut relay_enc = Encoder::new(&mut buf);
                msg.encode(&mut relay_enc)?;

                e.write_u16(buf.len() as u16)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::Authentication(Authentication {
                proto,
                algo,
                rdm,
                replay_detection,
                info,
            }) => {
                e.write_u16(11 + info.len() as u16)?;
                e.write_u8(*proto)?;
                e.write_u8(*algo)?;
                e.write_u8(*rdm)?;
                e.write_u64(*replay_detection)?;
                e.write_slice(info)?;
            }
            DhcpOption::ServerUnicast(addr) => {
                e.write_u16(16)?;
                e.write_u128((*addr).into())?;
            }
            DhcpOption::StatusCode(StatusCode { status, msg }) => {
                e.write_u16(2 + msg.len() as u16)?;
                e.write_u16((*status).into())?;
                e.write_slice(msg.as_bytes())?;
            }
            DhcpOption::RapidCommit => {
                e.write_u16(0)?;
            }
            DhcpOption::UserClass(UserClass { data }) => {
                e.write_u16(data.len() as u16)?;
                for s in data {
                    e.write_u16(s.len() as u16)?;
                    e.write_slice(s)?;
                }
            }
            DhcpOption::VendorClass(VendorClass { num, data }) => {
                e.write_u16(4 + data.len() as u16)?;
                e.write_u32(*num)?;
                for s in data {
                    e.write_u16(s.len() as u16)?;
                    e.write_slice(s)?;
                }
            }
            DhcpOption::VendorOpts(VendorOpts { num, opts }) => {
                let mut buf = Vec::new();
                let mut opt_enc = Encoder::new(&mut buf);
                opts.encode(&mut opt_enc)?;
                // buf now has total len
                e.write_u16(4 + buf.len() as u16)?;
                e.write_u32(*num)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::InterfaceId(id) => {
                e.write_u16(id.len() as u16)?;
                e.write_slice(id)?;
            }
            DhcpOption::ReconfMsg(msg_type) => {
                e.write_u16(1)?;
                e.write_u8((*msg_type).into())?;
            }
            DhcpOption::ReconfAccept => {
                e.write_u16(0)?;
            }
            DhcpOption::DomainNameServers(addrs) => {
                e.write_u16(addrs.len() as u16 * 16)?;
                for addr in addrs {
                    e.write_u128((*addr).into())?;
                }
            }
            DhcpOption::DomainSearchList(names) => {
                let mut buf = Vec::new();
                let mut name_encoder = BinEncoder::new(&mut buf);
                for name in names {
                    name.emit(&mut name_encoder)?;
                }
                e.write_u16(buf.len() as u16)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::IAPrefix(IAPrefix {
                preferred_lifetime,
                valid_lifetime,
                prefix_len,
                prefix_ip,
                opts,
            }) => {
                let mut buf = Vec::new();
                let mut opt_enc = Encoder::new(&mut buf);
                opts.encode(&mut opt_enc)?;
                // buf now has total len
                e.write_u16(25 + buf.len() as u16)?;
                // write data
                e.write_u32(*preferred_lifetime)?;
                e.write_u32(*valid_lifetime)?;
                e.write_u8(*prefix_len)?;
                e.write_u128((*prefix_ip).into())?;
                e.write_slice(&buf)?;
            }
            DhcpOption::InformationRefreshTime(time) => {
                e.write_u16(4)?;
                e.write_u32(*time)?;
            }
            DhcpOption::NtpServer(suboptions) => {
                let mut buf = Vec::new();
                let mut subopt_enc = Encoder::new(&mut buf);
                for suboption in suboptions {
                    suboption.encode(&mut subopt_enc)?;
                }
                e.write_u16(buf.len() as _)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::ClientArchType(types) => {
                let len: u16 =
                    (types.len() * 2)
                        .try_into()
                        .map_err(|_| EncodeError::TooManyItems {
                            max_num: types.len(),
                        })?;

                e.write_u16(len)?;
                for ty in types {
                    e.write_u16(ty.0)?;
                }
            }
            DhcpOption::ClientFqdn(fqdn) => {
                let mut buf = Vec::new();
                let mut fqdn_enc = Encoder::new(&mut buf);
                fqdn.encode(&mut fqdn_enc)?;
                e.write_u16(buf.len() as u16)?;
                e.write_slice(&buf)?;
            }
            DhcpOption::Unknown(UnknownOption { data, .. }) => {
                e.write_u16(data.len() as u16)?;
                e.write_slice(data)?;
            }
        };
        Ok(())
    }
}

#[inline]
fn first<T, F>(arr: &[T], f: F) -> Option<usize>
where
    T: Ord,
    F: Fn(&T) -> Ordering,
{
    if arr.is_empty() {
        return None;
    }

    let mut l = 0;
    let mut r = arr.len() - 1;
    while l <= r {
        let mid = (l + r) >> 1;
        // SAFETY: we know it is within the length
        let mid_cmp = f(unsafe { arr.get_unchecked(mid) });
        let prev_cmp = if mid > 0 {
            f(unsafe { arr.get_unchecked(mid - 1) }) == Ordering::Less
        } else {
            false
        };
        match mid_cmp {
            Ordering::Less => l = mid + 1,
            Ordering::Equal if (mid == 0 || prev_cmp) => return Some(mid),
            Ordering::Greater | Ordering::Equal if mid == 0 => return None,
            Ordering::Greater | Ordering::Equal => r = mid - 1,
        }
    }
    None
}

#[inline]
fn last<T, F>(arr: &[T], f: F) -> Option<usize>
where
    T: Ord,
    F: Fn(&T) -> Ordering,
{
    if arr.is_empty() {
        return None;
    }

    let n = arr.len();
    let mut l = 0;
    let mut r = n - 1;
    while l <= r {
        let mid = (l + r) >> 1;
        // SAFETY: we know it is within the length
        let mid_cmp = f(unsafe { arr.get_unchecked(mid) });
        let nxt_cmp = if mid < n && mid != n - 1 {
            f(unsafe { arr.get_unchecked(mid + 1) }) == Ordering::Greater
        } else {
            false
        };
        match mid_cmp {
            Ordering::Greater => r = mid - 1,
            Ordering::Equal if (mid == n - 1 || nxt_cmp) => return Some(mid),
            Ordering::Less | Ordering::Equal if mid == n - 1 => return None,
            Ordering::Less | Ordering::Equal => l = mid + 1,
        }
    }
    None
}

#[inline]
fn range_binsearch<T, F>(arr: &[T], f: F) -> Option<RangeInclusive<usize>>
where
    T: Ord,
    F: Fn(&T) -> Ordering,
{
    let first = first(arr, &f)?;
    let last = last(arr, &f)?;
    Some(first..=last)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::str::FromStr;

    use crate::v6::fqdn::{ClientFqdn, FqdnFlags};

    use super::*;
    #[test]
    fn test_range_binsearch() {
        let arr = vec![0, 1, 1, 1, 1, 4, 6, 7, 9, 9, 10];
        assert_eq!(Some(1..=4), range_binsearch(&arr, |x| x.cmp(&1)));

        let arr = vec![0, 1, 1, 1, 1, 4, 6, 7, 9, 9, 10];
        assert_eq!(Some(0..=0), range_binsearch(&arr, |x| x.cmp(&0)));

        let arr = vec![0, 1, 1, 1, 1, 4, 6, 7, 9, 9, 10];
        assert_eq!(Some(5..=5), range_binsearch(&arr, |x| x.cmp(&4)));

        let arr = vec![1, 2, 2, 2, 2, 3, 4, 7, 8, 8];
        assert_eq!(Some(8..=9), range_binsearch(&arr, |x| x.cmp(&8)));

        let arr = vec![1, 2, 2, 2, 2, 3, 4, 7, 8, 8];
        assert_eq!(Some(1..=4), range_binsearch(&arr, |x| x.cmp(&2)));

        let arr = vec![1, 2, 2, 2, 2, 3, 4, 7, 8, 8];
        assert_eq!(Some(7..=7), range_binsearch(&arr, |x| x.cmp(&7)));

        let arr = vec![1, 2, 2, 2, 2, 3, 4, 7, 8, 9];
        assert_eq!(Some(9..=9), range_binsearch(&arr, |x| x.cmp(&9)));

        let arr = vec![1, 2, 2, 2, 2, 3, 4, 7, 9, 8];
        assert_eq!(Some(0..=0), range_binsearch(&arr, |x| x.cmp(&1)));

        let arr: Vec<i32> = vec![];
        assert_eq!(None, range_binsearch(&arr, |x| x.cmp(&1)));

        let arr = vec![1, 1, 2, 2];
        assert_eq!(None, range_binsearch(&arr, |x| x.cmp(&3)));
    }

    #[test]
    fn test_dhcpv6_opts_parsing() {
        #[rustfmt::skip]
        let raw: Vec<u8> = vec![
            0x00, 0x01, // OPTION_CLIENTID(01)
            0x00, 0x06, // length 6
            0x1e, 0xed, 0xad, 0xd5, 0xb5, 0x10, // client duid
            0x00, 0x02, // OPTION_SERVERID(02)
            0x00, 0x0e, // length 14
            0x00, 0x01, 0x00, 0x01, 0x2c, 0xa9, 0x3f, 0x79,
            0x16, 0x42, 0xe2, 0x17, 0x84, 0x1a, // server duid
            0x00, 0x03, // OPTION_IA_NA(03)
            0x00, 0x28, // length 40 (include OPTION_IAADDR)
            0x00, 0x00, 0x00, 0x00, // IAID
            0x00, 0x00, 0x00, 0x3c, // T1 60
            0x00, 0x00, 0x00, 0x69, // T2 105
            0x00, 0x05, // OPTION_IAADDR(05)
            0x00, 0x18, // length 24
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x84, // IPv6 address
            0x00, 0x00, 0x00, 0x78, // preferred lifetime 120 seconds
            0x00, 0x00, 0x00, 0x78, // valid life time 120 seconds
            0x00, 0x07, // OPTION_PREFERENCE(07)
            0x00, 0x01, // length 1
            0x00, // preference 0
            0x00, 0x0d, // OPTION_STATUS_CODE(13)
            0x00, 0x09, // length 9
            0x00, 0x00, // status code 0
            0x73, 0x75, 0x63, 0x63, 0x65, 0x73, 0x73, // string `success`
            0x00, 0x17, // OPTION_DNS_SERVERS(23)
            0x00, 0x10, // length 16
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00,
            0x14, 0x42, 0xe2, 0xff, 0xfe, 0x17, 0x84, 0x1a, // IPv6 address
            0x00, 0x38, // OPTION_NTP_SERVER
            0x00, 0x2b, // length 43
            0x00, 0x01, // NTP_SUBOPTION_SRV_ADDR
            0x00, 0x10, // suboption-len 16
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00,
            0x14, 0x42, 0xe2, 0xff, 0xfe, 0x17, 0x84, 0x1a, // IPv6 address
            0x00, 0x03, // NTP_SUBOPTION_SRV_FQDN
            0x00, 0x13, // suboption-len 19
            0x01 ,0x33, 0x02, 0x64, 0x65, 0x04, 0x70, 0x6f, 0x6f, 0x6c,
            0x03, 0x6e, 0x74, 0x70, 0x03, 0x6f, 0x72, 0x67, 0x00 // 3.de.pool.ntp.org.
        ];

        let mut expected_opts = DhcpOptions::new();
        expected_opts.insert(DhcpOption::ClientId(vec![
            0x1e, 0xed, 0xad, 0xd5, 0xb5, 0x10,
        ]));
        expected_opts.insert(DhcpOption::ServerId(vec![
            0x00, 0x01, 0x00, 0x01, 0x2c, 0xa9, 0x3f, 0x79, 0x16, 0x42, 0xe2, 0x17, 0x84, 0x1a,
        ]));
        expected_opts.insert(DhcpOption::IANA(IANA {
            id: 0,
            t1: 60,
            t2: 105,
            opts: DhcpOptions(vec![DhcpOption::IAAddr(IAAddr {
                addr: Ipv6Addr::from([
                    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x02, 0x84,
                ]),
                preferred_life: 120,
                valid_life: 120,
                opts: DhcpOptions(Vec::new()),
            })]),
        }));
        expected_opts.insert(DhcpOption::Preference(0));
        expected_opts.insert(DhcpOption::StatusCode(StatusCode {
            status: 0.into(),
            msg: "success".into(),
        }));
        expected_opts.insert(DhcpOption::DomainNameServers(vec![Ipv6Addr::from([
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00, 0x14, 0x42, 0xe2, 0xff, 0xfe, 0x17,
            0x84, 0x1a,
        ])]));
        expected_opts.insert(DhcpOption::NtpServer(vec![
            NtpSuboption::ServerAddress(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a, 0x00, 0x00, 0x14, 0x42, 0xe2, 0xff, 0xfe, 0x17,
                0x84, 0x1a,
            ])),
            NtpSuboption::FQDN(Name::from_str("3.de.pool.ntp.org.").unwrap()),
        ]));

        let opts = DhcpOptions::decode(&mut Decoder::new(&raw)).unwrap();

        let mut buffer = Vec::new();
        expected_opts
            .encode(&mut Encoder::new(&mut buffer))
            .unwrap();

        assert_eq!(opts, expected_opts);
        assert_eq!(buffer.as_slice(), raw);
    }

    fn encode_opt(opt: &DhcpOption) -> Vec<u8> {
        let mut buf = Vec::new();
        opt.encode(&mut Encoder::new(&mut buf)).unwrap();
        buf
    }

    fn decode_opt(bytes: &[u8]) -> DhcpOption {
        DhcpOption::decode(&mut Decoder::new(bytes)).unwrap()
    }

    fn roundtrip(opt: DhcpOption) {
        let bytes = encode_opt(&opt);
        let decoded = decode_opt(&bytes);
        assert_eq!(opt, decoded);
        assert_eq!(encode_opt(&decoded), bytes);
    }

    #[test]
    fn test_client_fqdn_full_name() {
        let name = Name::from_str("www.example.com.").unwrap();
        assert!(name.is_fqdn());
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(FqdnFlags::default().set_s(true), name));
        // option code 39, length 18: flags(1) + 3www + 7example + 3com + 0
        let expected = vec![
            0x00, 39, 0x00, 18, 0x01, 3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0,
        ];
        assert_eq!(encode_opt(&opt), expected);
        roundtrip(opt);
    }

    #[test]
    fn test_client_fqdn_flags_only_empty_name() {
        let name = Name::new();
        assert!(!name.is_fqdn());
        assert_eq!(name.iter().count(), 0);
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(FqdnFlags::default().set_n(true), name));
        // option code 39, length 1: flags only (N=1)
        let expected = vec![0x00, 39, 0x00, 1, 0x04];
        assert_eq!(encode_opt(&opt), expected);
        let decoded = decode_opt(&expected);
        match &decoded {
            DhcpOption::ClientFqdn(fqdn) => {
                assert!(fqdn.flags().n());
                assert!(!fqdn.flags().s());
                assert!(!fqdn.domain().is_fqdn());
                assert_eq!(fqdn.domain().iter().count(), 0);
            }
            other => panic!("expected ClientFqdn, got {other:?}"),
        }
        roundtrip(opt);
    }

    #[test]
    fn test_client_fqdn_partial_name() {
        // a single-label partial name is not an FQDN and must not get a trailing 0
        let name = Name::from_str("host").unwrap();
        assert!(!name.is_fqdn());
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(FqdnFlags::default(), name));
        let expected = vec![0x00, 39, 0x00, 6, 0x00, 4, b'h', b'o', b's', b't'];
        assert_eq!(encode_opt(&opt), expected);
        let decoded = decode_opt(&expected);
        match &decoded {
            DhcpOption::ClientFqdn(fqdn) => {
                assert!(!fqdn.domain().is_fqdn());
                assert_eq!(fqdn.domain().to_ascii(), "host");
            }
            other => panic!("expected ClientFqdn, got {other:?}"),
        }
        roundtrip(opt);
    }

    #[test]
    fn test_client_fqdn_root_name() {
        let name = Name::root();
        assert!(name.is_fqdn());
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(FqdnFlags::default().set_o(true), name));
        // flags + terminating 0
        let expected = vec![0x00, 39, 0x00, 2, 0x02, 0x00];
        assert_eq!(encode_opt(&opt), expected);
        roundtrip(opt);
    }

    #[test]
    fn test_client_fqdn_rejects_compression_pointer() {
        // 0xC0 0x0C would be a DNS compression pointer; must not be read as a label
        let raw = vec![0x00, 39, 0x00, 3, 0x00, 0xC0, 0x0C];
        let err = DhcpOption::decode(&mut Decoder::new(&raw)).unwrap_err();
        match err {
            crate::error::DecodeError::InvalidData(code, _) => assert_eq!(code, 0xC0),
            other => panic!("expected InvalidData, got {other:?}"),
        }
    }

    #[test]
    fn test_client_fqdn_multi_label_partial_name() {
        let name = Name::from_str("host.example").unwrap();
        assert!(!name.is_fqdn());
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(FqdnFlags::default().set_s(true), name));
        // flags + 4host + 7example, no trailing 0
        let expected = vec![
            0x00, 39, 0x00, 14, 0x01, 4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p',
            b'l', b'e',
        ];
        assert_eq!(encode_opt(&opt), expected);
        let decoded = decode_opt(&expected);
        match &decoded {
            DhcpOption::ClientFqdn(fqdn) => {
                assert!(!fqdn.domain().is_fqdn());
                assert_eq!(fqdn.domain().to_ascii(), "host.example");
                assert!(fqdn.flags().s());
            }
            other => panic!("expected ClientFqdn, got {other:?}"),
        }
        roundtrip(opt);
    }

    #[test]
    fn test_client_fqdn_in_message() {
        use crate::v6::{Encodable, Message, MessageType};

        let mut msg = Message::new(MessageType::Request);
        msg.set_xid([0x11, 0x22, 0x33]);
        msg.opts_mut()
            .insert(DhcpOption::ClientFqdn(ClientFqdn::new(
                FqdnFlags::default().set_n(true),
                Name::from_str("node").unwrap(),
            )));

        let bytes = msg.to_vec().unwrap();
        let decoded = Message::decode(&mut Decoder::new(&bytes)).unwrap();
        assert_eq!(decoded.msg_type(), MessageType::Request);
        match decoded.opts().get(OptionCode::ClientFqdn) {
            Some(DhcpOption::ClientFqdn(fqdn)) => {
                assert!(fqdn.flags().n());
                assert!(!fqdn.flags().s());
                assert!(!fqdn.domain().is_fqdn());
                assert_eq!(fqdn.domain().to_ascii(), "node");
            }
            other => panic!("expected ClientFqdn in message, got {other:?}"),
        }
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_client_fqdn_nos_bits_on_wire() {
        // S=1 O=1 N=0 → 0x03; then N=1 must clear S → 0x06 (N|O)
        let flags = FqdnFlags::default().set_s(true).set_o(true).set_n(true);
        assert!(flags.n() && flags.o() && !flags.s());
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(flags, Name::new()));
        assert_eq!(encode_opt(&opt), vec![0x00, 39, 0x00, 1, 0x06]);
    }

    #[test]
    fn test_client_fqdn_truncated_label_is_error() {
        // label length 4 but only 2 bytes remain in the option
        let raw = vec![0x00, 39, 0x00, 4, 0x00, 4, b'a', b'b'];
        assert!(DhcpOption::decode(&mut Decoder::new(&raw)).is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn test_client_fqdn_serde() {
        let opt = DhcpOption::ClientFqdn(ClientFqdn::new(
            FqdnFlags::default().set_o(true),
            Name::from_str("www.example.com.").unwrap(),
        ));
        let json = serde_json::to_string(&opt).unwrap();
        let back: DhcpOption = serde_json::from_str(&json).unwrap();
        assert_eq!(opt, back);
    }
    #[test]
    fn test_option_length_boundaries() {
        // RapidCommit has no payload; trailing bytes must be rejected
        let raw = [0x00, 0x0e, 0x00, 0x02, 0x00, 0x17];
        assert!(DhcpOption::decode(&mut Decoder::new(&raw)).is_err());
        // Truncated StatusCode must error instead of underflowing option length
        let raw = [0x00, 0x0d, 0x00, 0x01, 0x00];
        assert!(DhcpOption::decode(&mut Decoder::new(&raw)).is_err());
        // Declared length longer than the remaining packet
        let raw = [0x00, 0x01, 0x00, 0x06, 0x01, 0x02];
        assert!(matches!(
            DhcpOption::decode(&mut Decoder::new(&raw)),
            Err(DecodeError::NotEnoughBytes)
        ));
    }

    #[test]
    fn test_domain_search_list_rejects_compression_pointer() {
        // A DNS compression pointer (0xc00c) is not valid in a DHCPv6 option.
        let raw = [0x00, 0x18, 0x00, 0x02, 0xc0, 0x0c];
        assert!(DhcpOption::decode(&mut Decoder::new(&raw)).is_err());
    }
}
