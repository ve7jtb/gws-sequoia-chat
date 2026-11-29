import {basicSetup} from 'codemirror';
import {Compartment,EditorState} from '@codemirror/state';
import {EditorView,keymap} from '@codemirror/view';
import {markdown,markdownLanguage} from '@codemirror/lang-markdown';
import {markdownDecorations,markdownPreview} from './markdown-decorations.js';

const $=id=>document.getElementById(id);
const origin=window.location.origin,opener=window.opener;
const style=new Compartment();
let port,view,saved,pending,bom='',styled=true,preview=false,closed=false;

function editorStyle(){
 if(preview)return [markdownPreview.of(true),EditorState.readOnly.of(true),EditorView.editable.of(false),markdownDecorations];
 return styled?markdownDecorations:[];
}

function dirty(){return !!view&&!view.state.doc.eq(saved);}
function toolbar(){$('save').disabled=!dirty()||!!pending;}
function warn(event){if(dirty()){event.preventDefault();event.returnValue='';}}

function clear(message){
 if(closed)return;
 closed=true;
 window.removeEventListener('beforeunload',warn);
 window.removeEventListener('message',bind);
 window.clearInterval(openerCheck);
 window.clearTimeout(bindTimeout);
 if(view){
  view.destroy();
  $('editor').replaceChildren();
 }
 view=saved=pending=null;
 bom='';
 $('file-name').textContent='File editor';
 document.title='Local file editor · Sequoia Chat Lab';
 $('status').textContent=message;
 $('style').hidden=true;
 $('preview').hidden=true;
 $('save').disabled=true;
 port?.close();
}

function save(){
 if(closed||!port||!dirty()||pending)return;
 pending=view.state.doc;
 toolbar();
 $('status').textContent='Encrypting and saving…';
 port.postMessage({type:'save',text:bom+view.state.sliceDoc()});
}

function load({name,text,markdown:formatted}){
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
   }
  }),
  ...(formatted?[markdown({base:markdownLanguage}),style.of(editorStyle())]:[]),
 ]});
 saved=state.doc;
 view=new EditorView({state,parent:$('editor')});
 $('file-name').textContent=name;
 document.title=name+' · Sequoia Chat Lab';
 $('status').textContent=formatted?'Choose Preview to see formatting on every line.':'';
 $('style').hidden=!formatted;
 $('preview').hidden=!formatted;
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
  if(data?.type==='saved'&&pending){
   saved=pending;
   pending=null;
   $('status').textContent=dirty()?'Saved. Newer edits are unsaved.':'Encrypted and saved.';
   toolbar();
  }
  if(data?.type==='save-error'){
   pending=null;
   $('status').textContent=data.message;
   toolbar();
  }
  if(data?.type==='lock'){
   clear('Vault locked. Editor closed.');
   window.close();
  }
 };
 port.postMessage({type:'initialized'});
}

$('save').onclick=save;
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
