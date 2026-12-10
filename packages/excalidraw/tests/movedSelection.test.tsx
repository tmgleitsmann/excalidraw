import React from "react";

import { KEYS } from "@excalidraw/common";

import { Excalidraw } from "../index";

import { API } from "./helpers/api";
import { Keyboard, Pointer } from "./helpers/ui";
import { render } from "./test-utils";

it("does not reselect a moved rectangle when clicking its former position", async () => {
  await render(<Excalidraw handleKeyboardGlobally />);
  const rectangle = API.createElement({
    id: "moved-rectangle",
    type: "rectangle",
    x: 100,
    y: 100,
    width: 100,
    height: 100,
    backgroundColor: "#ffffff",
    fillStyle: "solid",
  });
  API.setElements([rectangle]);
  const mouse = new Pointer("mouse");
  mouse.clickAt(105, 150);
  expect(Object.keys(window.h.state.selectedElementIds)).toEqual([
    rectangle.id,
  ]);

  Keyboard.withModifierKeys({ shift: true }, () => {
    for (let i = 0; i < 6; i++) {
      Keyboard.keyPress(KEYS.ARROW_RIGHT);
    }
  });
  expect(API.getElement(rectangle).x).toBe(130);
  Keyboard.keyPress(KEYS.ESCAPE);
  expect(Object.keys(window.h.state.selectedElementIds)).toEqual([]);

  mouse.clickAt(105, 150);
  expect(Object.keys(window.h.state.selectedElementIds)).toEqual([]);
});
