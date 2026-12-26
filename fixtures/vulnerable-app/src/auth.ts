import AsyncStorage from '@react-native-async-storage/async-storage';

export const saveSession = async (authToken: string) => {
  await AsyncStorage.setItem('authToken', authToken);
};
