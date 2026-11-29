import test from 'node:test';
import assert from 'node:assert/strict';
import {EditorState} from '@codemirror/state';
import {markdown,markdownLanguage} from '@codemirror/lang-markdown';
import {markdownPreview,markdownRanges} from '../app/local-files/markdown-decorations.js';

test('Markdown preview formats the caret line and preserves the document source',()=>{
 const doc='# Heading\n\n**Bold** and *italic* with `code` and [link](https://example.invalid).';
 function decorations(preview){
  const state=EditorState.create({doc,selection:{anchor:0},extensions:[
   markdown({base:markdownLanguage}),markdownPreview.of(preview),
  ]});
  const ranges=markdownRanges(state,{from:0,to:doc.length});
  const result=[];
  ranges.between(0,doc.length,(from,to,decoration)=>{
   result.push({text:state.sliceDoc(from,to),className:decoration.spec.class||''});
  });
  assert.equal(state.sliceDoc(),doc);
  return result;
 }
 const inline=decorations(false),preview=decorations(true);
 assert(!inline.some(range=>range.text==='#'));
 assert(preview.some(range=>range.text==='#'&&range.className===''));
 for(const name of ['heading-1','strong','emphasis','code','link']){
  assert(preview.some(range=>range.className.includes('markdown-'+name)),name);
 }
 assert(preview.some(range=>range.text==='](https://example.invalid)'&&range.className===''));
});
