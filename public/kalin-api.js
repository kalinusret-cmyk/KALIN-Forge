async function kalinSendSupport(data){
 const r=await fetch("/api/support",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
 const d=await r.json(); if(!r.ok) throw new Error(d.error||"Gönderilemedi."); return d;
}
async function kalinSendIdea(data){
 const r=await fetch("/api/idea",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
 const d=await r.json(); if(!r.ok) throw new Error(d.error||"Gönderilemedi."); return d;
}