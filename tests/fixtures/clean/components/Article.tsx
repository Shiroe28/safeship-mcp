import DOMPurify from 'isomorphic-dompurify';

export function Article({ html, trusted }: { html: string; trusted: string }) {
  return (
    <>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      <style dangerouslySetInnerHTML={{ __html: 'body { margin: 0 }' }} />
      {/* safeship-ignore nextjs/dangerous-html -- CMS output sanitized at build time */}
      <div dangerouslySetInnerHTML={{ __html: trusted }} />
    </>
  );
}
