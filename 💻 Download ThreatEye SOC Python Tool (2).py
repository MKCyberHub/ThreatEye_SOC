#!/usr/bin/env python3
"""ThreatEye SOC - read-only local security posture and CSV log triage."""
import csv, json, os, platform, re, subprocess, threading, datetime, tkinter as tk
from tkinter import ttk, filedialog, messagebox

BG='#0b1220'; PANEL='#142238'; FG='#e9f2ff'; MUTED='#9ab0ca'; ACC='#48c7e8'
LEVEL={'High':'#ff647c','Medium':'#ffbb55','Low':'#5dcda6','Info':'#6ba9f8'}

def command(args):
    try:
        r=subprocess.run(args, capture_output=True, text=True, timeout=8, errors='replace')
        return r.returncode,(r.stdout+'\n'+r.stderr).strip()
    except (OSError,subprocess.TimeoutExpired): return -1,''

def finding(level,title,evidence,advice,source='Local check'):
    return dict(severity=level,title=title,evidence=evidence,remediation=advice,source=source)

def posture():
    result=[]; system=platform.system()
    if system=='Windows':
        rc,out=command(['netsh','advfirewall','show','allprofiles'])
        if rc==0:
            states=re.findall(r'^State\s+(ON|OFF)\b',out,re.I|re.M)
            if any(x.upper()=='OFF' for x in states): result.append(finding('High','Firewall profile disabled',f'{sum(x.upper()=="OFF" for x in states)} of {len(states)} reported profiles are OFF.','Review and enable appropriate Windows Firewall profiles.'))
            elif states: result.append(finding('Info','Firewall profiles enabled',f'{len(states)} reported profiles ON.','Maintain firewall rules and review exceptions.'))
            else: result.append(finding('Info','Firewall status not parsed','Command returned output, but profile states were not recognized.','Check Windows Security manually.'))
        else: result.append(finding('Info','Firewall check unavailable','Could not query Windows firewall.','Run a manual check in Windows Security.'))
        rc,out=command(['netstat','-ano','-p','tcp'])
    elif system=='Linux':
        rc,out=command(['ufw','status'])
        if rc==0 and re.search(r'Status:\s+inactive',out,re.I): result.append(finding('Medium','UFW inactive','UFW reports inactive; another firewall may still be active.','Verify the host firewall policy and whether nftables/firewalld is active.'))
        elif rc==0 and re.search(r'Status:\s+active',out,re.I): result.append(finding('Info','UFW active','UFW reports active.','Review allowed inbound services.'))
        else: result.append(finding('Info','Firewall status not verified','UFW unavailable or not reporting status.','Check nftables, firewalld or host firewall configuration.'))
        rc,out=command(['ss','-lnt'])
        if rc!=0: rc,out=command(['netstat','-lnt'])
    else:
        result.append(finding('Info','Platform check limited',f'{system} is not covered by firewall checks.','Review host security settings manually.'))
        rc,out=-1,''
    if rc==0:
        listening=[line.strip() for line in out.splitlines() if re.search(r'\bLISTEN(?:ING)?\b',line,re.I)]
        result.append(finding('Info','TCP listening endpoints',f'{len(listening)} listening entries reported. This is not a vulnerability count.','Review unexpected services and restrict exposure.'))
        exposed=[]
        for line in listening:
            if re.search(r'(?:0\.0\.0\.0|\[?::\]?|\*)[:.]?(?:22|3389)\b',line): exposed.append(line[:170])
        if exposed: result.append(finding('Medium','Review remote-access listeners','Potential all-interface SSH/RDP listeners:\n'+'\n'.join(exposed[:6]),'Confirm business need, network exposure, authentication and firewall rules.'))
    else: result.append(finding('Info','Listening port check unavailable','ss/netstat could not run.','Inspect active listeners with approved system tools.'))
    result.append(finding('Info','Vulnerability scan scope','This lightweight posture check does not perform CVE/package audits or prove exploitability.','Use approved vulnerability management tools for authenticated CVE assessment.'))
    return result

def analyze_csv(path):
    items=[]; failed={}; total=0
    with open(path,'r',encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        if not reader.fieldnames: raise ValueError('CSV must contain a header row.')
        keys={k.lower().strip():k for k in reader.fieldnames}
        def field(row,*names):
            for name in names:
                if name in keys: return str(row.get(keys[name],'') or '').strip()
            return ''
        for row in reader:
            total+=1
            if total>100000: raise ValueError('CSV exceeds 100,000 rows; split into smaller files.')
            event=field(row,'event','event_type','action','message','status').lower()
            source=field(row,'source_ip','ip','src_ip','client_ip') or 'unknown'
            if any(x in event for x in ('failed login','login failed','authentication failure','failed password','4625')):
                failed[source]=failed.get(source,0)+1
            if any(x in event for x in ('account locked','account lockout','4740')):
                items.append(finding('High','Account lockout event',f'CSV row {total}, source {source}: {event[:150]}','Validate the account and investigate preceding authentication activity.','Imported CSV'))
    for source,n in sorted(failed.items(),key=lambda x:-x[1]):
        if n>=10: items.append(finding('High','Repeated authentication failures',f'{n} failed login events from {source} across the imported file. No time window inferred.','Correlate with timestamps, users and successful logins.','Imported CSV'))
        elif n>=5: items.append(finding('Medium','Multiple authentication failures',f'{n} failed login events from {source} across the imported file.','Review source and affected accounts.','Imported CSV'))
    if not items: items.append(finding('Info','Log analysis completed',f'{total} rows read; no configured alert thresholds met.','Add relevant event mappings and correlate with other evidence.','Imported CSV'))
    return items,total

class App:
    def __init__(self,root):
        self.root=root; self.items=[]; self.rows=0; self.last_scan='Not run'
        root.title('ThreatEye SOC | MKCyberHub'); root.geometry('1100x740'); root.minsize(850,600); root.configure(bg=BG)
        style=ttk.Style(); style.theme_use('clam'); style.configure('Treeview',background=PANEL,foreground=FG,fieldbackground=PANEL,rowheight=32,borderwidth=0); style.configure('Treeview.Heading',background='#233c5a',foreground=FG,font=('Segoe UI',10,'bold')); style.map('Treeview',background=[('selected','#28577b')])
        top=tk.Frame(root,bg=BG); top.pack(fill='x',padx=24,pady=(22,10))
        tk.Label(top,text='🛡  THREATEYE SOC',font=('Segoe UI',24,'bold'),bg=BG,fg=FG).pack(side='left')
        tk.Label(top,text='MKCyberHub  |  Read-only Endpoint + Log Triage',font=('Segoe UI',10),bg=BG,fg=MUTED).pack(side='right')
        controls=tk.Frame(root,bg=BG); controls.pack(fill='x',padx=24,pady=8)
        for text,action in [('Scan Local Posture',self.scan),('Import Security CSV',self.import_log),('Export JSON Report',self.export),('Clear',self.clear)]:
            tk.Button(controls,text=text,command=action,bg='#225475',fg='white',activebackground=ACC,relief='flat',font=('Segoe UI',10,'bold'),padx=13,pady=9).pack(side='left',padx=(0,10))
        self.stats=tk.Frame(root,bg=BG); self.stats.pack(fill='x',padx=24,pady=12)
        self.cards={}
        for name in ['Findings','High','Medium','Low','Info']:
            frame=tk.Frame(self.stats,bg=PANEL,padx=15,pady=10); frame.pack(side='left',fill='both',expand=True,padx=5)
            tk.Label(frame,text=name.upper(),fg=MUTED,bg=PANEL,font=('Segoe UI',10)).pack(anchor='w')
            lbl=tk.Label(frame,text='0',fg=LEVEL.get(name,FG),bg=PANEL,font=('Segoe UI',24,'bold')); lbl.pack(anchor='w'); self.cards[name]=lbl
        mid=tk.Frame(root,bg=BG); mid.pack(fill='both',expand=True,padx=28,pady=8)
        left=tk.Frame(mid,bg=PANEL); left.pack(side='left',fill='both',expand=True,padx=(0,12))
        tk.Label(left,text='SECURITY FINDINGS',font=('Segoe UI',13,'bold'),bg=PANEL,fg=FG).pack(anchor='w',padx=14,pady=12)
        columns=('Severity','Finding','Source'); self.tree=ttk.Treeview(left,columns=columns,show='headings',height=12)
        for c,w in [('Severity',90),('Finding',320),('Source',120)]: self.tree.heading(c,text=c); self.tree.column(c,width=w,anchor='w')
        self.tree.pack(fill='both',expand=True,padx=12,pady=(0,12)); self.tree.bind('<<TreeviewSelect>>',self.select)
        right=tk.Frame(mid,bg=PANEL,width=310); right.pack(side='right',fill='y'); right.pack_propagate(False)
        tk.Label(right,text='SEVERITY DISTRIBUTION',font=('Segoe UI',12,'bold'),bg=PANEL,fg=FG).pack(anchor='w',padx=14,pady=12)
        self.chart=tk.Canvas(right,width=285,height=220,bg=PANEL,highlightthickness=0); self.chart.pack(padx=10)
        tk.Label(right,text='EVIDENCE & REMEDIATION',font=('Segoe UI',12,'bold'),bg=PANEL,fg=FG).pack(anchor='w',padx=14,pady=(16,6))
        self.detail=tk.Text(right,bg='#0e1a2b',fg=FG,wrap='word',relief='flat',font=('Consolas',10),height=12,padx=10,pady=10); self.detail.pack(fill='both',expand=True,padx=12,pady=(0,12)); self.detail.insert('1.0','Select a finding to view evidence and recommended action.'); self.detail.configure(state='disabled')
        self.status=tk.Label(root,text='Ready. Local checks do not require administrator privileges; some checks may be unavailable.',bg=BG,fg=MUTED,anchor='w'); self.status.pack(fill='x',padx=28,pady=(0,16)); self.refresh()
    def setstatus(self,text): self.status.configure(text=text)
    def scan(self):
        self.setstatus('Checking local system...')
        def worker():
            data=posture(); self.root.after(0,lambda:self.add(data,'Local posture scan completed'))
        threading.Thread(target=worker,daemon=True).start()
    def import_log(self):
        path=filedialog.askopenfilename(title='Choose security event CSV',filetypes=[('CSV files','*.csv')]);
        if not path:return
        try:
            data,count=analyze_csv(path); self.rows+=count; self.add(data,f'Imported {count} CSV events')
        except Exception as e: messagebox.showerror('Import failed',str(e))
    def add(self,data,status):
        self.items.extend(data); self.last_scan=datetime.datetime.now().astimezone().isoformat(timespec='seconds'); self.refresh(); self.setstatus(status)
    def clear(self): self.items=[]; self.rows=0; self.last_scan='Not run'; self.refresh(); self.setstatus('Cleared.')
    def refresh(self):
        for item in self.tree.get_children():self.tree.delete(item)
        for i,f in enumerate(self.items):self.tree.insert('', 'end',iid=str(i),values=(f['severity'],f['title'],f['source']))
        counts={k:sum(f['severity']==k for f in self.items) for k in LEVEL}; counts['Findings']=sum(f['severity']!='Info' for f in self.items)
        for k,v in counts.items():self.cards[k].configure(text=str(v))
        self.chart.delete('all'); maximum=max([counts[k] for k in LEVEL]+[1])
        for i,k in enumerate(LEVEL):
            y=20+i*48; self.chart.create_text(12,y,anchor='w',text=k,fill=FG,font=('Segoe UI',10)); self.chart.create_rectangle(90,y-8,90+160*counts[k]/maximum,y+9,fill=LEVEL[k],outline=''); self.chart.create_text(260,y,anchor='e',text=str(counts[k]),fill=FG)
    def select(self,_):
        selected=self.tree.selection()
        if not selected:return
        f=self.items[int(selected[0])]; text=f"{f['severity'].upper()}: {f['title']}\n\nEvidence:\n{f['evidence']}\n\nRecommended action:\n{f['remediation']}\n\nSource: {f['source']}"
        self.detail.configure(state='normal'); self.detail.delete('1.0','end'); self.detail.insert('1.0',text); self.detail.configure(state='disabled')
    def export(self):
        if not self.items:messagebox.showinfo('No data','Run a scan or import logs first.');return
        path=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('JSON','*.json')],initialfile='threateye_report.json')
        if not path:return
        data={'tool':'ThreatEye SOC','host':platform.node(),'platform':platform.platform(),'generated_at':datetime.datetime.now().astimezone().isoformat(),'log_rows_analyzed':self.rows,'findings':self.items,'disclaimer':'Read-only posture checks and heuristic CSV triage; not a comprehensive vulnerability scan.'}
        try:
            with open(path,'w',encoding='utf-8') as f:json.dump(data,f,indent=2,ensure_ascii=False)
            self.setstatus('Report saved: '+path)
        except OSError as e:messagebox.showerror('Export failed',str(e))

if __name__=='__main__':
    root=tk.Tk(); App(root); root.mainloop()
