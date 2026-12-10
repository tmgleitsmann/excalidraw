import { CODES } from "@excalidraw/common";
import { pointFrom } from "@excalidraw/math";

import type { LocalPoint } from "@excalidraw/math";

import { Excalidraw } from "../index";

import { API } from "./helpers/api";
import { Keyboard } from "./helpers/ui";
import { fireEvent, render, screen } from "./test-utils";

it("pastes variable pen pressure along with the stroke color", async () => {
  await render(<Excalidraw handleKeyboardGlobally />);
  const points = [
    pointFrom<LocalPoint>(0, 0),
    pointFrom<LocalPoint>(50, 10),
    pointFrom<LocalPoint>(100, 0),
  ];
  const source = API.createElement({
    type: "freedraw",
    points,
    strokeColor: "#e03131",
  });
  const target = API.createElement({ type: "freedraw", points, y: 100 });
  API.setElements([source, target]);
  API.setSelectedElements([target]);
  fireEvent.click(screen.getByTitle("Constant"));
  API.setSelectedElements([source]);
  fireEvent.click(screen.getByTitle("Variable"));

  Keyboard.withModifierKeys({ ctrl: true, alt: true }, () => {
    Keyboard.codeDown(CODES.C);
  });
  API.setSelectedElements([target]);
  Keyboard.withModifierKeys({ ctrl: true, alt: true }, () => {
    Keyboard.codeDown(CODES.V);
  });

  const pasted = API.getElement(target);
  expect(pasted.strokeColor).toBe(source.strokeColor);
  expect(pasted.strokeOptions.variability).toBe("variable");
});
