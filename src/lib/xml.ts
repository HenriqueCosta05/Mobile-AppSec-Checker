import { XMLParser, XMLValidator } from 'fast-xml-parser';

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '',
  parseAttributeValue: false,
  isArray: (name, _path, _leaf, isAttribute) => !isAttribute && name !== 'manifest',
});

export const parseXml = (content: string): any =>
  XMLValidator.validate(content) === true ? parser.parse(content) : undefined;
