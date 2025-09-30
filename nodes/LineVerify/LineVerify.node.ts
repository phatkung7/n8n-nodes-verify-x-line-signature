import { createHmac } from 'crypto';
import { NodeApiError } from 'n8n-workflow';
import type {
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  IDataObject,
  JsonObject,
} from 'n8n-workflow';

export class LineVerify implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'LINE Signature Verify',
    name: 'lineVerify',
    icon: 'file:line.svg',
    group: ['transform'],
    version: 1,
    description: 'Verify LINE webhook signature using Channel Secret',
    defaults: {
      name: 'LINE Signature Verify',
    },
    inputs: ['main'],
    outputs: ['main'],
    credentials: [
      {
        name: 'lineApi',
        required: true,
      },
    ],
    properties: [
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        options: [
          {
            name: 'Verify Signature',
            value: 'verifySignature',
            description: 'Verify the X-Line-Signature header from LINE webhook',
            action: 'Verify LINE webhook signature',
          },
        ],
        default: 'verifySignature',
      },
      {
        displayName: 'Signature Header Name',
        name: 'signatureHeader',
        type: 'string',
        default: 'x-line-signature',
        description: 'Name of the header containing the LINE signature',
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];
    const operation = this.getNodeParameter('operation', 0) as string;

    if (operation === 'verifySignature') {
      const credentials = (await this.getCredentials('lineApi')) as IDataObject;
      const channelSecret = credentials.channelSecret as string;
      const signatureHeader = this.getNodeParameter('signatureHeader', 0) as string;

      if (!channelSecret) {
        throw new NodeApiError(this.getNode(), { message: 'Channel Secret is required' } as JsonObject);
      }

      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const headers = item.json.headers as { [key: string]: string | undefined } | undefined;

        if (!headers || typeof headers !== 'object') {
          throw new NodeApiError(this.getNode(), { message: 'Headers not found or invalid' } as JsonObject);
        }

        const signature = headers[signatureHeader];
        let rawBody = item.json.rawBody as string | Buffer | undefined;

        if (!signature) {
          throw new NodeApiError(this.getNode(), { message: `Missing ${signatureHeader} header` } as JsonObject);
        }

        // Fallback to stringified body if rawBody is missing
        if (!rawBody && item.json.body) {
          console.log('Warning: rawBody missing, falling back to stringified body');
          rawBody = JSON.stringify(item.json.body);
        }

        if (!rawBody) {
          throw new NodeApiError(this.getNode(), { message: 'Raw body is missing' } as JsonObject);
        }

        // Convert rawBody to Buffer
        if (typeof rawBody === 'string') {
          rawBody = Buffer.from(rawBody);
        } else if (!Buffer.isBuffer(rawBody)) {
          throw new NodeApiError(this.getNode(), { message: 'Raw body is not a string or Buffer' } as JsonObject);
        }

        const computedSignature = createHmac('sha256', channelSecret)
          .update(rawBody)
          .digest('base64');

        if (computedSignature !== signature) {
          console.log('Signature mismatch:', { computed: computedSignature, received: signature });
          throw new NodeApiError(this.getNode(), { message: 'Invalid signature' } as JsonObject);
        }

        // Parse raw body to JSON and pass it through
        let parsedBody: IDataObject;
        try {
          parsedBody = JSON.parse(rawBody.toString()) as IDataObject;
        } catch (error) {
          throw new NodeApiError(this.getNode(), { message: 'Invalid JSON body' } as JsonObject);
        }

        returnData.push({
          json: parsedBody,
          pairedItem: { item: i },
        });
      }
    }

    return [returnData];
  }
}
