package rules

import "testing"

func TestSource(t *testing.T) {
	for _, c := range []struct{ path, bad, good, id string }{
		{"app/webhook/route.ts", "export async function POST(){}", "export async function POST(){stripe.webhooks.constructEvent(body,sig,secret)}", "WEBHOOK-VERIFY"},
		{"api/webhooks.ts", "// verify()\nexport default handler", "export default handler(resend.webhooks.verify(options))", "WEBHOOK-VERIFY"},
		{"a.tsx", "<div dangerouslySetInnerHTML={{__html:v}}/>", "<div>{v}</div>", "REACT-HTML"},
		{"a.ts", "db.query(\x60select * from users where id=\x24{id}\x60)", "db.query('select * from users where id=$1',[id])", "SQL-DYNAMIC"},
		{"a.js", "{'Access-Control-Allow-Origin': '*'}", "{origin:'https://example.com'}", "CORS-WILDCARD"},
		{"a.js", "process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", "process.env.SUPABASE_SERVICE_ROLE_KEY", "NEXT-PUBLIC"},
		{"a.sql", "alter table posts disable row level security", "alter table posts enable row level security", "DB-RLS"},
		{"a.sql", "create policy allposts on posts using(true)", "create policy mine on posts using(auth.uid()=user_id)", "DB-POLICY"},
		{"wrangler.toml", "API_KEY = 'test'", "NAME = 'test'", "WORKER-VARS"},
	} {
		hits := Source(c.path, []byte(c.bad))
		if len(hits) != 1 || hits[0].ID != c.id || len(Source(c.path, []byte(c.good))) != 0 {
			t.Error(c.id, hits)
		}
	}
}
