"""Fail fast on invalid local or Docker environment configuration."""
import argparse, os
from dotenv import load_dotenv
load_dotenv()

def main():
 p=argparse.ArgumentParser();p.add_argument('--production',action='store_true');a=p.parse_args();errors=[]
 secret=os.getenv('AUTH_SECRET','').strip();pg=os.getenv('POSTGRES_PASSWORD','').strip();admin=os.getenv('ADMIN_PASSWORD','');email=os.getenv('ADMIN_EMAIL','').strip().lower()
 if len(secret.encode())<32 or secret.lower().startswith(('replace-with','change-me')):errors.append('AUTH_SECRET must be at least 32 random bytes; do not use a placeholder.')
 if len(pg)<20 or pg.lower().startswith(('replace-with','change-me')):errors.append('POSTGRES_PASSWORD must be at least 20 characters; do not use a placeholder.')
 if len(admin)<12 or admin.lower().startswith(('replace-with','change-me')):errors.append('ADMIN_PASSWORD must be at least 12 characters; do not use a placeholder.')
 import re
 if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) or email.endswith('@example.com'):errors.append('ADMIN_EMAIL must be a real email address, not an example address.')
 database_url=os.getenv('DATABASE_URL','').strip()
 if not database_url:errors.append('DATABASE_URL must be configured.')
 elif not (database_url.startswith(('sqlite:///','postgresql://','postgresql+psycopg://'))):errors.append('DATABASE_URL must be SQLite or PostgreSQL (postgresql+psycopg).')
 redis_url=os.getenv('REDIS_URL','').strip()
 if not redis_url or not redis_url.startswith(('redis://','rediss://')):errors.append('REDIS_URL must use redis:// or rediss://.')
 cors=[x.strip() for x in os.getenv('CORS_ORIGINS','').split(',') if x.strip()]
 if not cors or '*' in cors:errors.append('CORS_ORIGINS must contain exact allowed origins; wildcard is not allowed.')
 if a.production or os.getenv("APP_ENV","").lower()=="production":
   if os.getenv('APP_ENV','').lower()!='production':errors.append('Set APP_ENV=production.')
   if not database_url.startswith('postgresql'):
    errors.append('Production DATABASE_URL must use PostgreSQL.')
   elif not any(x in database_url.lower() for x in ('sslmode=require','sslmode=verify-ca','sslmode=verify-full')):
    errors.append('Production DATABASE_URL must enforce PostgreSQL TLS with sslmode=require or stronger.')
   if not os.getenv('REDIS_URL','').startswith('rediss://'):errors.append('Production REDIS_URL must use TLS (rediss://).')
   if os.getenv('ENABLE_MTA_AUTH_CHECKS','false').lower()=='true' and len(os.getenv('MTA_SHARED_SECRET','').encode())<32:errors.append('MTA_SHARED_SECRET must be at least 32 random bytes when trusted-MTA checks are enabled.')
   if any(not x.startswith('https://') for x in cors):errors.append('Production CORS_ORIGINS must use HTTPS origins.')
   if not os.getenv('VITE_API_URL','').startswith('https://'):errors.append('Production VITE_API_URL must use HTTPS.')
 if errors:
  print('Environment validation failed:');[print('- '+x) for x in errors];raise SystemExit(1)
 print('Environment validation passed. Keep .env out of source control.')
if __name__=='__main__':main()
