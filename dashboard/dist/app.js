const $ = id => document.getElementById(id);
let records=replay, page=0, request=0;
const pageSize=100;
function cell(tr,text) {
  const td=tr.insertCell(); td.textContent=text; return td;
}
function render() {
  const query=$('search').value.trim().toLowerCase();
  const scope=$('scope').value;
  const hits=records.map((row,index)=>({row,index})).filter(({row})=>
    (scope!=='Findings'||row.finding!=='telemetry') && (scope!=='IOC sightings'||row.misp_event_id) &&
    (!query||JSON.stringify(row).toLowerCase().replaceAll('_',' ').includes(query.replaceAll('_',' '))));
  const start=page*pageSize;
  $('events').replaceChildren();
  for (const {row,index} of hits.slice(start,start+pageSize)) {
    const tr=$('events').insertRow();
    const inspect=document.createElement('button');
    inspect.textContent='#'+(row.frame||row.line||index+1);
    inspect.onclick=()=>{ $('detail').querySelector('pre').textContent=JSON.stringify(row,null,2); $('detail').showModal(); };
    cell(tr,'').append(inspect);
    const time=Date.parse(row.timestamp);
    cell(tr,Number.isFinite(time)?new Date(time).toISOString().slice(11,23):'—');
    cell(tr,row.sensor);
    const observation=row.finding==='telemetry'?row.action:row.finding.replaceAll('_',' ');
    const td=cell(tr,observation.slice(0,160)); if(row.finding!=='telemetry') td.className='finding';
    cell(tr,[row.source_ip,row.destination_ip].filter(Boolean).join(' → ')||'—');
  }
  $('prev').disabled=page===0; $('next').disabled=start+pageSize>=hits.length;
  $('count').textContent=hits.length?(start+1)+'–'+Math.min(start+pageSize,hits.length)+' of '+hits.length+' records':'No matching records';
}
function load(rows,label) {
  records=rows; page=0; $('dataset').textContent=label;
  $('summary').textContent=rows.length+' records    /    '+rows.filter(r=>r.finding!=='telemetry').length+' findings    /    '+rows.filter(r=>r.misp_event_id).length+' IOC sightings';
  $('scope').selectedIndex=0; $('search').value=''; render();
}
async function openFile(file) {
  const token=++request;
  if(!file) return;
  try {
    if(file.size>16*1024*1024) throw Error('Choose a file under 16 MiB.');
    $('status').textContent='Reading '+file.name+'…';
    const buffer=await file.arrayBuffer();
    if(token!==request) return;
    const magic=new DataView(buffer).byteLength>=4?new DataView(buffer).getUint32(0):0;
    const capture=[0xd4c3b2a1,0xa1b2c3d4,0x4d3cb2a1,0xa1b23c4d,0x0a0d0d0a].includes(magic)||/\.(pcap|cap|pcapng)$/i.test(file.name);
    const rows=capture?readCapture(buffer):readLogs(new TextDecoder('utf-8',{fatal:true}).decode(buffer),/\.(jsonl?|ndjson)$/i.test(file.name));
    if(!rows.length) throw Error('The file contains no records.');
    load(rows,file.name); $('status').textContent='';
  } catch(e) { if(token===request) $('status').textContent=file.name+' — '+e.message; }
}
$('drop').onclick=()=>$('file').click();
$('file').onchange=()=>{openFile($('file').files[0]);$('file').value='';};
for(const event of ['dragover','drop']) window.addEventListener(event,e=>e.preventDefault());
$('drop').ondragover=e=>{e.preventDefault();$('drop').classList.add('over');};
$('drop').ondragleave=()=>$('drop').classList.remove('over');
$('drop').ondrop=e=>{e.preventDefault();$('drop').classList.remove('over');openFile(e.dataTransfer.files[0]);};
$('prev').onclick=()=>{page--;render();}; $('next').onclick=()=>{page++;render();};
$('search').oninput=$('scope').onchange=()=>{page=0;render();};
$('sample').onclick=()=>{request++;$('status').textContent='';load(replay,'SOC lab replay');};
load(replay,'SOC lab replay');
