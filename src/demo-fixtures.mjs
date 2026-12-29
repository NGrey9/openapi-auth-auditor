/**
 * Built-in Demo Fixtures: Vulnerable vs Hardened OpenAPI 3.1 Specs
 */

import { auditOpenApiContent } from './auditor.mjs';

export const VULNERABLE_OPENAPI_YAML = `openapi: 3.1.0
info:
  title: Acme SaaS Billing API (Vulnerable Demo)
  version: 1.0.0
servers:
  - url: http://api.acme-saas.example.com/v1
components:
  securitySchemes:
    queryKey:
      type: apiKey
      in: query
      name: api_key
    legacyBasic:
      type: http
      scheme: basic
    oauthImplicit:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://auth.acme-saas.example.com/authorize
          scopes:
            read: Read access
  schemas:
    UserUpdateInput:
      type: object
      properties:
        displayName:
          type: string
        role:
          type: string
        webhookUrl:
          type: string
          format: uri
        tags:
          type: array
          items:
            type: string
    UserResponse:
      type: object
      properties:
        id:
          type: string
        email:
          type: string
        passwordHash:
          type: string
        apiSecret:
          type: string
paths:
  /users/{userId}:
    get:
      summary: Fetch user profile
      security:
        - queryKey: []
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: string
        - name: limit
          in: query
          schema:
            type: integer
      responses:
        '200':
          description: User profile
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/UserResponse'
    patch:
      summary: Update user profile
      security: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UserUpdateInput'
      responses:
        '200':
          description: Updated
  /admin/metrics:
    get:
      summary: Export platform diagnostics
      security:
        - queryKey: []
      responses:
        '200':
          description: OK
`;

export const HARDENED_OPENAPI_YAML = `openapi: 3.1.0
info:
  title: Acme SaaS Billing API (Hardened)
  version: 2.0.0
servers:
  - url: https://api.acme-saas.example.com/v2
security:
  - oauth2AuthCode:
      - users:read
components:
  securitySchemes:
    oauth2AuthCode:
      type: oauth2
      flows:
        authorizationCode:
          authorizationUrl: https://auth.acme-saas.example.com/authorize
          tokenUrl: https://auth.acme-saas.example.com/token
          scopes:
            users:read: Read own user profile
            users:write: Update own user profile
            admin:metrics: Read internal metrics
  schemas:
    UserUpdateInput:
      type: object
      additionalProperties: false
      properties:
        displayName:
          type: string
          maxLength: 120
        role:
          type: string
          readOnly: true
          enum: [member, billing]
        webhookUrl:
          type: string
          format: uri
          pattern: '^https://[a-z0-9.-]+/'
          maxLength: 512
        tags:
          type: array
          maxItems: 10
          items:
            type: string
            maxLength: 32
    UserResponse:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
          format: uuid
        email:
          type: string
          format: email
        passwordHash:
          type: string
          writeOnly: true
paths:
  /users/{userId}:
    get:
      summary: Fetch caller-owned user profile (enforces owner tenant check)
      security:
        - oauth2AuthCode:
            - users:read
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: string
            format: uuid
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
      responses:
        '200':
          description: User profile
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/UserResponse'
    patch:
      summary: Update caller-owned user profile (verifies caller ownership)
      security:
        - oauth2AuthCode:
            - users:write
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UserUpdateInput'
      responses:
        '200':
          description: Updated
  /admin/metrics:
    get:
      summary: Export platform diagnostics
      x-required-role: platform-admin
      security:
        - oauth2AuthCode:
            - admin:metrics
      responses:
        '200':
          description: OK
`;

export function runDemoAudit() {
  const vulnerable = auditOpenApiContent(VULNERABLE_OPENAPI_YAML, { filePath: 'demo/vulnerable-api.yaml' });
  const hardened = auditOpenApiContent(HARDENED_OPENAPI_YAML, { filePath: 'demo/hardened-api.yaml' });
  return { vulnerable, hardened };
}
