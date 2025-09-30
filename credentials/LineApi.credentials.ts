import type { ICredentialType, INodeProperties } from 'n8n-workflow';

export class LineApi implements ICredentialType {
  name = 'lineApi';
  displayName = 'LINE API';
  documentationUrl = 'https://developers.line.biz/en/docs/messaging-api/';
  properties: INodeProperties[] = [
    {
      displayName: 'Channel Secret',
      name: 'channelSecret',
      type: 'string',
						typeOptions: { password: true },
      default: '',
      required: true,
      description: 'Channel Secret from LINE Developers Console',
    },
  ];
}
