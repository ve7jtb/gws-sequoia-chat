import {basicSetup} from 'codemirror';
import {Compartment,EditorState} from '@codemirror/state';
import {EditorView,keymap} from '@codemirror/view';
import {markdown,markdownLanguage} from '@codemirror/lang-markdown';
import {markdownDecorations,markdownPreview} from './markdown-decorations.js';

const $=id=>document.getElementById(id);
const origin=window.location.origin,opener=window.opener;
const style=new Compartment();
let port,view,saved,drafted,pending,draftTimer,bom='',styled=true,preview=false,closed=false;
const draftDelay=500;

function editorStyle(){
 if(preview)return [markdownPreview.of(true),EditorState.readOnly.of(true),EditorView.editable.of(false),markdownDecorations];
 return styled?markdownDecorations:[];
}

function dirty(){return !!view&&!view.state.doc.eq(saved);}
function needsCheckpoint(){return !!view&&!view.state.doc.eq(drafted);}
function toolbar(){
 $('save').disabled=$('discard-draft').disabled=!dirty()||!!pending;
 $('discard-draft').hidden=!dirty();
}
function warn(event){if(needsCheckpoint()){event.preventDefault();event.returnValue='';}}

function sendActivity(event){
 if(event.isTrusted&&!closed&&view)port.postMessage({type:'activity'});
}

function scheduleDraft(){
 if(closed||pending||draftTimer||!needsCheckpoint())return;
 draftTimer=window.setTimeout(()=>{
  draftTimer=null;
  if(needsCheckpoint()&&!pending)write('draft');
 },draftDelay);
}

function write(kind){
 window.clearTimeout(draftTimer);
 draftTimer=null;
 pending=view.state.doc;
 toolbar();
 if(kind==='save')$('status').textContent='Encrypting and saving…';
 port.postMessage({type:kind,text:kind==='draft'&&!dirty()?null:bom+view.state.sliceDoc()});
}

function clear(message){
 if(closed)return;
 closed=true;
 window.removeEventListener('beforeunload',warn);
 window.removeEventListener('message',bind);
 window.clearInterval(openerCheck);
 window.clearTimeout(bindTimeout);
 window.clearTimeout(draftTimer);
 if(view){
  view.destroy();
  $('editor').replaceChildren();
 }
 view=saved=drafted=pending=null;
 bom='';
 $('file-name').textContent='File editor';
 document.title='Local file editor · Sequoia Chat Lab';
 $('status').textContent=message;
 $('style').hidden=true;
 $('preview').hidden=true;
 $('discard-draft').hidden=true;
 $('save').disabled=true;
 port?.close();
}

function save(){
 if(closed||!port||!dirty()||pending)return;
 write('save');
}

function load({name,text,draft,markdown:formatted}){
 if(view||typeof text!=='string')return;
 bom=text.startsWith('\ufeff')?'\ufeff':'';
 if(bom)text=text.slice(1);
 const separator=text.match(/\r\n|\r|\n/)?.[0]||'\n';
 if(/[\r\n]/.test(text.replaceAll(separator,''))){
  $('status').textContent='This file uses mixed line endings and cannot be edited without changing them.';
  return;
 }
 const state=EditorState.create({doc:text,extensions:[
  EditorState.lineSeparator.of(separator),
  EditorView.cspNonce.of(__EDITOR_STYLE_NONCE__),
  basicSetup,EditorView.lineWrapping,
  keymap.of([{key:'Mod-s',run:()=>{save();return true;}}]),
  EditorView.updateListener.of(update=>{
   if(update.docChanged){
    if(!pending)$('status').textContent=dirty()?'Unsaved changes.':'';
    toolbar();
    scheduleDraft();
   }
  }),
  ...(formatted?[markdown({base:markdownLanguage}),style.of(editorStyle())]:[]),
 ]});
 saved=state.doc;
 drafted=saved;
 view=new EditorView({state,parent:$('editor')});
 $('file-name').textContent=name;
 document.title=name+' · Sequoia Chat Lab';
 $('status').textContent=formatted?'Choose Preview to see formatting on every line.':'';
 $('style').hidden=!formatted;
 $('preview').hidden=!formatted;
 if(typeof draft==='string'){
  if(bom&&draft.startsWith(bom))draft=draft.slice(1);
  // Apply the recovered text as an edit, leaving the saved revision as the baseline.
  view.dispatch({changes:{from:0,to:saved.length,insert:draft}});
  drafted=view.state.doc;
  window.clearTimeout(draftTimer);
  draftTimer=null;
  $('status').textContent='Recovered encrypted draft. Save encrypted to replace the file.';
 }
 toolbar();
 view.focus();
}

function bind(event){
 if(closed||port||event.origin!==origin||event.source!==opener||event.data?.type!=='local-file-editor-bind'||event.ports.length!==1)return;
 window.clearTimeout(bindTimeout);
 port=event.ports[0];
 port.onmessage=({data})=>{
  if(closed)return;
  if(data?.type==='document')load(data);
  if(data?.type==='error')$('status').textContent=data.message;
  if((data?.type==='saved'||data?.type==='drafted')&&pending){
   if(data.type==='saved')saved=pending;
   drafted=pending;
   pending=null;
   $('status').textContent=needsCheckpoint()?'Unsaved changes.':dirty()?'Encrypted draft saved.':
    data.type==='saved'?'Encrypted and saved.':'';
   toolbar();
   scheduleDraft();
  }
  if((data?.type==='save-error'||data?.type==='draft-error')&&pending){
   const earlier=pending;
   pending=null;
   $('status').textContent=(data.type==='draft-error'?'Draft could not be saved. ':'')+data.message;
   toolbar();
   // A later edit can retry, but a persistent error must not start a write loop.
   if(!view.state.doc.eq(earlier))scheduleDraft();
  }
  if(data?.type==='lock'){
   clear('Vault locked. Editor closed.');
   window.close();
  }
 };
 port.postMessage({type:'initialized'});
}

$('save').onclick=save;
$('discard-draft').onclick=()=>{
 if(pending||!dirty()||!window.confirm('Discard unsaved edits and return to the saved file?'))return;
 view.dispatch({changes:{from:0,to:view.state.doc.length,insert:saved}});
 // Clear the saved draft immediately so reopening cannot recover discarded text.
 if(needsCheckpoint()&&!pending)write('draft');
 view.focus();
};
$('editor').addEventListener('keydown',sendActivity);
$('editor').addEventListener('input',sendActivity);
$('style').onclick=()=>{
 if(!view)return;
 styled=!styled;
 view.dispatch({effects:style.reconfigure(editorStyle())});
 $('style').setAttribute('aria-pressed',String(styled));
 view.focus();
};
$('preview').onclick=()=>{
 if(!view)return;
 preview=!preview;
 // Reconfigure the existing editor to retain the draft, undo history and save state.
 view.dispatch({effects:style.reconfigure(editorStyle())});
 $('preview').textContent=preview?'Back to editing':'Preview';
 $('style').hidden=preview;
 if(!preview)view.focus();
};
$('close').onclick=()=>window.close();
window.addEventListener('beforeunload',warn);
window.addEventListener('pagehide',()=>{port?.postMessage({type:'closed'});clear('Editor closed.');});
window.addEventListener('message',bind);
const openerCheck=window.setInterval(()=>{
 if(!opener||opener.closed){clear('Open a file from encrypted Local files.');window.close();}
},500);
const bindTimeout=window.setTimeout(()=>{if(!port)clear('Open a file from encrypted Local files.');},8000);
opener?.postMessage({type:'local-file-editor-ready'},origin);
