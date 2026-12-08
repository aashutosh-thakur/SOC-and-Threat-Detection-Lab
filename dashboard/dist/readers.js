/* Offline evidence readers. Preserve frame and line numbers for investigation. */
function readCapture(buffer) {
  const bytes = new Uint8Array(buffer), view = new DataView(buffer);
  const magic = Array.from(bytes.slice(0,4), n => n.toString(16).padStart(2,'0')).join('');
  const little = ['d4c3b2a1','4d3cb2a1'].includes(magic);
  if (!little && !['a1b2c3d4','a1b23c4d'].includes(magic))
    throw Error('Expected classic PCAP. For PCAPNG, save the capture as tcpdump/pcap in Wireshark.');
  if (bytes.length < 24) throw Error('Incomplete PCAP header.');
  const word = pos => view.getUint32(pos,little);
  const link = word(20) & 65535;
  const nano = ['4d3cb2a1','a1b23c4d'].includes(magic);
  const rows = [];
  for (let pos=24; pos<bytes.length;) {
    if (rows.length >= 50000) throw Error('Open a capture with at most 50,000 frames.');
    if (pos+16 > bytes.length) throw Error('Incomplete packet header.');
    const size=word(pos+8), start=pos+16, end=start+size;
    if (end>bytes.length) throw Error('Incomplete captured packet.');
    const row={frame:rows.length+1,timestamp:new Date(word(pos)*1000+Math.floor(word(pos+4)/(nano?1e6:1e3))).toISOString(),
      sensor:'PCAP',action:'Frame',finding:'telemetry',captured_bytes:size,wire_bytes:word(pos+12),link_type:link};
    let ip=start, type=0;
    if (link===1 && size>=14) {
      type=view.getUint16(start+12); ip+=14;
      while ([0x8100,0x88a8].includes(type) && ip+4<=end) {type=view.getUint16(ip+2); ip+=4;}
      row.action=type===0x806?'ARP':'Ethernet';
    } else if (link===101 && size) type=bytes[ip]>>4===4?0x800:0x86dd;
    if (type===0x800 && ip+20<=end && bytes[ip]>>4===4) {
      const address=p=>Array.from(bytes.slice(p,p+4)).join('.');
      row.source_ip=address(ip+12); row.destination_ip=address(ip+16);
      const proto=bytes[ip+9], header=(bytes[ip]&15)*4;
      row.action=({1:'ICMP',6:'TCP',17:'UDP'})[proto] || 'IPv4 protocol '+proto;
      if ([6,17].includes(proto) && header>=20 && ip+header+4<=end &&
          view.getUint16(ip+2)>=header+4 && !(view.getUint16(ip+6)&8191)) {
        row.source_port=view.getUint16(ip+header); row.destination_port=view.getUint16(ip+header+2);
      }
    } else if (type===0x86dd && ip+40<=end) {
      const address=p=>Array.from({length:8},(_,i)=>view.getUint16(p+2*i).toString(16)).join(':');
      row.source_ip=address(ip+8); row.destination_ip=address(ip+24); row.action='IPv6';
    }
    rows.push(row); pos=end;
  }
  return rows;
}

function readLogs(text,structured) {
  if (text.includes('\0')) throw Error('Binary input. Choose a text log or classic PCAP.');
  const rows=[];
  for (const [index,line] of text.split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    if (rows.length>=50000) throw Error('Open a log with at most 50,000 records.');
    let row;
    if (structured || line.trimStart().startsWith('{')) {
      try {
        const obj=JSON.parse(line);
        if (!obj || typeof obj!=='object' || Array.isArray(obj)) throw Error();
        row={...obj,line:index+1,sensor:String(obj.sensor || (obj.rule?'Wazuh':'JSON')),
          host:String(obj.host?.name || obj.agent?.name || obj.host || ''),
          source_ip:String(obj.source_ip || obj.data?.srcip || ''),
          action:String(obj.action || obj.rule?.description || obj.message || 'Event'),
          timestamp:obj.timestamp || obj['@timestamp'],finding:String(obj.finding || (obj.rule?'wazuh_alert':'telemetry'))};
      } catch {throw Error('Invalid JSON record on line '+(index+1)+'. Use one object per line.');}
    } else {
      const stamp=line.match(/^\S+/)[0];
      const ssh=line.match(/Failed password .*? from ([\da-fA-F:.]+)/);
      row={line:index+1,sensor:'Log',action:ssh?'SSH authentication failure':line,source_ip:ssh?.[1] || '',
        timestamp:/^\d{4}-\d\d-\d\dT/.test(stamp)?stamp:null,message:line,finding:'telemetry'};
    }
    rows.push(row);
  }
  return rows;
}
