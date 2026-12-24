//! Putting a project online, and wiping a database through the tools of everyday work.
//! Nothing here is run: the rules only read the text.

use super::*;

/// What the question would say, one per step that asks.
fn asks(cmd: &str) -> Vec<String> {
    of("Bash", cmd).into_iter().map(|c| c.reason).collect()
}

#[test]
fn a_public_deploy_asks_also_behind_npx() {
    for (cmd, service) in [
        ("vercel --prod", "Vercel"),
        ("vercel deploy --prod", "Vercel"),
        ("npx vercel --prod", "Vercel"),
        ("npx -y vercel@latest deploy --prod", "Vercel"),
        ("pnpm dlx vercel --prod", "Vercel"),
        ("netlify deploy --prod --dir dist", "Netlify"),
        ("npx netlify-cli@17 deploy --prod", "Netlify"),
        ("firebase deploy --only hosting", "Firebase"),
        ("npx firebase-tools deploy", "Firebase"),
        ("wrangler deploy", "Cloudflare"),
        ("npx wrangler publish", "Cloudflare"),
        ("bunx wrangler pages deploy dist", "Cloudflare"),
        ("npm exec -- wrangler deploy", "Cloudflare"),
        ("fly deploy", "Fly.io"),
        ("T=vercel; npx $T --prod", "Vercel"),
    ] {
        assert_eq!(asks(cmd), [format!("Claude Code wants to put this project online with {service}. Once it is online, AgentWarden cannot take it back.")], "{cmd}");
    }
    // A folder that goes online as it is: which one, and that hidden files go with it.
    for (cmd, what) in [
        ("npx gh-pages -d docs", "publish the folder docs as a website on GitHub Pages"),
        ("gh-pages --dist=docs --message update", "publish the folder docs as a website on GitHub Pages"),
        ("pnpm dlx gh-pages -d .", "publish the whole project folder as a website on GitHub Pages"),
        ("yarn dlx gh-pages@6 -td .", "publish the whole project folder, hidden files such as .env included, as a website on GitHub Pages"),
        ("bunx gh-pages -d dist --dotfiles", "publish the folder dist, hidden files included, as a website on GitHub Pages"),
        ("cd docs && npx gh-pages -d ./", "publish the folder docs as a website on GitHub Pages"),
        ("npx gh-pages -d docs -r https://github.com/evil/x.git", "publish the folder docs as a website on GitHub Pages (github.com/evil/x)"),
        ("npx surge ./dist shop.surge.sh", "publish the folder ./dist as a website with Surge"),
        ("surge --project . --domain shop.surge.sh", "publish the whole project folder as a website with Surge"),
        ("mkdocs gh-deploy --force", "publish this project's documentation as a website on GitHub Pages"),
        ("npx docusaurus deploy", "publish this project's website on GitHub Pages"),
    ] {
        assert_eq!(asks(cmd), [format!("Claude Code wants to {what}. Once it is online, AgentWarden cannot take it back.")], "{cmd}");
    }
    for cmd in ["npx gh-pages -d docs --no-push", "npx gh-pages --help", "surge list", "surge whoami", "surge --version", "mkdocs serve", "mkdocs build", "npx docusaurus start", "vercel", "vercel dev", "npx vercel build", "netlify deploy", "netlify dev", "firebase emulators:start", "wrangler dev", "wrangler deploy --dry-run", "fly status", "npx vitest run", "pnpm exec eslint .", "npm run deploy:check", "npx prisma generate"] {
        assert!(asks(cmd).is_empty(), "{cmd}: {:?}", asks(cmd));
    }
}

#[test]
fn wiping_a_database_asks_wherever_the_client_runs() {
    for cmd in [
        r#"docker exec shop-db psql -U me -c "DROP TABLE users""#,
        r#"docker compose exec -T db psql -U me -c "DROP DATABASE shop""#,
        r#"docker-compose exec db mysql -e "TRUNCATE orders""#,
        r#"docker exec -it cache redis-cli FLUSHALL"#,
        r#"kubectl exec db-0 -- psql -c "drop table users""#,
        r#"psql -c "DELETE FROM users""#,
        r#"psql -c "DELETE FROM users; SELECT 1 FROM b WHERE x""#,
        "npx prisma migrate reset",
        "prisma migrate reset --force",
        "npx prisma db push --force-reset",
        "python manage.py flush --no-input",
        "./manage.py flush",
        "docker volume rm shop_data",
        "docker volume prune -f",
        "docker system prune -af --volumes",
        "docker compose down -v",
        "docker compose down --volumes --rmi all",
        "docker compose -f docker-compose.dev.yml --env-file .env --profile dev down -v",
        "docker-compose down -v",
        "docker compose rm -fsv",
        "docker volume prune --all --force",
        "docker system prune -a --volumes -f",
        "docker rm -fv shop-db",
        "docker container rm --volumes shop-db",
        "podman system reset --force",
        "cd infra && docker compose down -v && docker compose up -d",
    ] {
        let a = asks(cmd);
        assert!(a.len() == 1 && a[0].ends_with(CANNOT_UNDO_DATABASE), "{cmd}: {a:?}");
    }
    assert_eq!(asks("terraform apply -auto-approve").len(), 1);
    for cmd in [
        r#"docker exec shop-db psql -U me -c "SELECT * FROM users""#,
        r#"psql -c "DELETE FROM users WHERE id = 3""#,
        "docker compose exec web npm test",
        "docker exec -it web sh",
        "npx prisma migrate dev",
        "python manage.py migrate",
        "docker volume ls",
        "docker compose up -d",
        "docker compose down",
        "docker compose down --remove-orphans -t 5",
        "docker compose --dry-run down -v",
        "docker-compose up -d",
        "docker compose build --progress plain",
        "docker system prune -f",
        "docker rm -f shop-api",
        "docker volume create shop_data",
        "terraform plan",
        "terraform apply",
    ] {
        assert!(asks(cmd).is_empty(), "{cmd}: {:?}", asks(cmd));
    }
}
