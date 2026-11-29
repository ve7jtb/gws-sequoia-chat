import {Facet} from '@codemirror/state';
import {syntaxTree} from '@codemirror/language';
import {Decoration,ViewPlugin,WidgetType} from '@codemirror/view';

const styledNodes={
 StrongEmphasis:'markdown-strong',
 Emphasis:'markdown-emphasis',
 InlineCode:'markdown-code',
 Strikethrough:'markdown-strike',
};
const delimiters=new Set(['EmphasisMark','CodeMark','StrikethroughMark','HeaderMark','QuoteMark']);
const hidden=Decoration.replace({});
export const markdownPreview=Facet.define({combine:values=>values.includes(true)});

class Bullet extends WidgetType {
 toDOM(view){
  const span=view.dom.ownerDocument.createElement('span');
  span.textContent='•';
  span.className='markdown-bullet';
  return span;
 }
}
const bullet=Decoration.replace({widget:new Bullet()});

export function markdownRanges(state,viewport){
 const ranges=[];
 // Reveal source on any line touched by a selection, including the caret.
 const selected=state.facet(markdownPreview)?[]:state.selection.ranges.map(range=>[
  state.doc.lineAt(range.from).from,state.doc.lineAt(range.to).to,
 ]);
 const editing=(from,to)=>selected.some(([start,end])=>from<=end&&to>=start);
 const mark=(from,to,className)=>{
  if(from<to)ranges.push(Decoration.mark({class:className}).range(from,to));
 };
 syntaxTree(state).iterate({from:viewport.from,to:viewport.to,enter(ref){
  const {name,from,to,node}=ref;
  if(from===to)return;
  if(styledNodes[name])mark(from,to,styledNodes[name]);
  if(/^ATXHeading[1-6]$/.test(name))mark(from,to,'markdown-heading markdown-heading-'+name.at(-1));
  if(name==='Blockquote')mark(from,to,'markdown-quote');
  // Only ordinary inline links are styled. Keep destinations inert and leave
  // image syntax and reference links available as source.
  if(name==='Link'&&node.getChild('URL')){
   const [open,close]=node.getChildren('LinkMark');
   if(open&&close){
    mark(open.to,close.from,'markdown-link');
    if(!editing(from,to)&&state.doc.lineAt(close.from).to>=to){
     ranges.push(hidden.range(open.from,open.to),hidden.range(close.from,to));
    }
   }
  }
  if(editing(from,to))return;
  if(delimiters.has(name))ranges.push(hidden.range(from,to));
  if(name==='ListMark'&&node.parent?.parent?.name==='BulletList')ranges.push(bullet.range(from,to));
 }});
 return Decoration.set(ranges,true);
}

export const markdownDecorations=ViewPlugin.fromClass(class{
 constructor(view){this.ranges=markdownRanges(view.state,view.viewport);}
 update(update){
  if(update.docChanged||update.selectionSet||update.viewportChanged||syntaxTree(update.startState)!==syntaxTree(update.state)||
     update.startState.facet(markdownPreview)!==update.state.facet(markdownPreview))
   this.ranges=markdownRanges(update.state,update.view.viewport);
 }
},{decorations:plugin=>plugin.ranges});
