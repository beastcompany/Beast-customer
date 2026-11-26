# BEAST MONEY TRANSFER

BEAST is a multi-country money transfer platform.

## Applications

- Customer application: /customer/
- Private owner application: /owner/
- API health: /api/health

## Technology

- Node.js
- Express
- PostgreSQL
- HTML, CSS and JavaScript

## Local development

Install dependencies:

npm install --prefix server

Start the application:

npm --prefix server start

## Render deployment

This project includes render.yaml.

Set DATABASE_URL as a private environment variable in Render.
Never commit .env files or database credentials.

## Security

Financial operations must remain disabled until the required
security, compliance and payment-provider integrations are complete.
